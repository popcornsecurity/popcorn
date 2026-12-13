package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/popcornsecurity/popcorn/internal/config"
	"github.com/popcornsecurity/popcorn/skills"
)

func call(t *testing.T, s *Server, tool string, params fields, fail bool) fields {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	text, failed := s.callTool(context.Background(), tool, raw)
	if failed != fail {
		t.Fatalf("%s error=%v, expected %v: %s", tool, failed, fail, text)
	}
	if fail {
		return nil
	}
	var v fields
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return v
}

func TestRepositoryProposalThroughMCP(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"dev", "org", ".terraform/vendor"} {
		path := filepath.Join(root, dir)
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "main.tf"), []byte("# existing\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{EmbeddedSkill: skills.PopcornSkillMarkdown}
	open := call(t, s, "popcorn_open_repo", fields{"path": root}, false)
	if open["initialized"] != false || len(open["terraform_directories"].([]any)) != 2 {
		t.Fatal(open)
	}
	call(t, s, "popcorn_init", fields{"demo": true}, false)
	call(t, s, "popcorn_init", fields{"demo": true}, true)
	call(t, s, "popcorn_init", fields{"config_path": filepath.Join(t.TempDir(), "popcorn.yaml"), "demo": true}, true)
	args := fields{"terraform_root": "org", "provider_alias": "organization"}
	call(t, s, "popcorn_prepare_change", args, true)
	call(t, s, "popcorn_configure", fields{"safety_confirmed": true, "kernels": []string{"aws/block-leave-organization"}}, false)
	call(t, s, "popcorn_compile", fields{}, true)
	call(t, s, "popcorn_prepare_change", fields{"terraform_root": "../"}, true)
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "outside")); err != nil {
		t.Fatal(err)
	}
	call(t, s, "popcorn_prepare_change", fields{"terraform_root": "outside"}, true)
	call(t, s, "popcorn_prepare_change", fields{"terraform_root": "org", "provider_alias": "alias.injected"}, true)
	proposal := call(t, s, "popcorn_prepare_change", args, false)
	if proposal["status"] != "PROPOSED" || proposal["deployment"] != "UNKNOWN" {
		t.Fatal(proposal)
	}
	files := proposal["files"].(fields)
	if len(files) != 6 || !strings.Contains(files["org/popcorn_sandbox.tf"].(string), "aws.organization") {
		t.Fatal(files)
	}
	call(t, s, "popcorn_check_change", args, true)
	// The editor writes files, never the server.
	for name, data := range files {
		path := filepath.Join(root, name)
		if _, err := os.Stat(path); !os.IsNotExist(err) || !strings.HasPrefix(name, "org/") {
			t.Fatalf("unexpected pre-existing file %s", name)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data.(string)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	s = &Server{}
	if call(t, s, "popcorn_open_repo", fields{"path": root}, false)["initialized"] != true {
		t.Fatal("did not resume")
	}
	checked := call(t, s, "popcorn_check_change", args, false)
	if checked["status"] != "FILES_MATCH" || checked["deployment"] != "UNKNOWN" {
		t.Fatal(checked)
	}
	if call(t, s, "popcorn_verify", fields{}, false)["deployment"] != "UNKNOWN" {
		t.Fatal("inferred deployment")
	}
	if err := os.WriteFile(filepath.Join(root, "org/modules/popcorn_sandbox/extra.tf"), []byte("# preserve me"), 0644); err != nil {
		t.Fatal(err)
	}
	call(t, s, "popcorn_check_change", args, true)
	if err := os.WriteFile(filepath.Join(root, "org/popcorn_sandbox.tf"), []byte("# local edit"), 0644); err != nil {
		t.Fatal(err)
	}
	proposal = call(t, s, "popcorn_prepare_change", args, false)
	if len(proposal["existing_files_to_review"].([]any)) != 1 || len(proposal["extra_files_to_review"].([]any)) != 1 {
		t.Fatal(proposal)
	}
	if data, err := os.ReadFile(filepath.Join(root, "org/main.tf")); err != nil || string(data) != "# existing\n" {
		t.Fatal("modified existing file")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.WaiversDir = "../outside"
	if err := cfg.Save(""); err != nil {
		t.Fatal(err)
	}
	call(t, s, "popcorn_status", fields{}, true)
}

func TestMCPReviewsAreBoundToTheFinding(t *testing.T) {
	s := &Server{}
	root := t.TempDir()
	call(t, s, "popcorn_open_repo", fields{"path": root}, false)
	call(t, s, "popcorn_init", fields{"demo": true}, false)
	k := "aws/block-default-vpc-creation"
	call(t, s, "popcorn_dry_run", fields{"kernels": []string{k}, "days": 0}, true)
	limited := call(t, s, "popcorn_inspect_hits", fields{"kernel": k, "days": 1}, false)
	if limited["count"] != float64(0) {
		t.Fatal(limited)
	}
	hits := call(t, s, "popcorn_inspect_hits", fields{"kernel": k}, false)
	if hits["count"] != float64(1) || hits["hits"].([]any)[0].(fields)["request_parameters"] != nil {
		t.Fatal(hits)
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mode = "aws" // A local export with no independent delivery record.
	if err := cfg.Save(""); err != nil {
		t.Fatal(err)
	}
	path := cfg.ResolvePath(cfg.Logs.EventsPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), "CreateDefaultVpc", "CreateVpc")), 0600); err != nil {
		t.Fatal(err)
	}
	st := call(t, s, "popcorn_configure", fields{"kernels": []string{k}, "safety_confirmed": true}, false)
	if st["next_conflict_card"].(fields)["verdict"] != "INSUFFICIENT_COVERAGE" {
		t.Fatal(st)
	}
	call(t, s, "popcorn_prepare_change", fields{"terraform_root": "."}, true)
	call(t, s, "popcorn_configure", fields{"acknowledge_coverage_for": []string{k, "aws/another-rule"}}, true)
	st = call(t, s, "popcorn_configure", fields{"acknowledge_coverage_for": st["coverage_review"]}, false)
	if st["unresolved_conflict_count"] != float64(0) || st["coverage"].(fields)["verified"] != false {
		t.Fatal(st)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	st = call(t, s, "popcorn_status", fields{}, false)
	call(t, s, "popcorn_configure", fields{"acknowledge_coverage_for": []string{k}}, true)
	card := st["next_conflict_card"].(fields)
	if card["verdict"] != "IMPACTED" || card["sample_hits"] != nil {
		t.Fatal(card)
	}
	call(t, s, "popcorn_prepare_change", fields{"terraform_root": "."}, true)
}

func TestWorkspaceLogConfinement(t *testing.T) {
	s := &Server{Repo: t.TempDir()}
	s.ConfigPath = filepath.Join(s.Repo, "popcorn.yaml")
	if err := os.Symlink(t.TempDir(), filepath.Join(s.Repo, "outside")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../logs.json", "outside/logs.json"} {
		cfg := config.DefaultDemoConfig(name)
		if err := cfg.Save(s.ConfigPath); err != nil {
			t.Fatal(err)
		}
		if _, err := s.workspaceConfig(); err == nil {
			t.Fatalf("accepted external log path %q", name)
		}
	}
}
