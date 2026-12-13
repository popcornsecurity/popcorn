package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/popcornsecurity/popcorn/internal/config"
	awsorg "github.com/popcornsecurity/popcorn/internal/org/aws"
	"github.com/popcornsecurity/popcorn/internal/simulator"
)

func privateHome(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(h, ".config"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	return h
}
func writeTest(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConversationalDemoAndApprovals(t *testing.T) {
	h := privateHome(t)
	repo := t.TempDir()
	s := &Server{Plugin: true}
	call(t, s, "popcorn_init", fields{"demo": true, "approved": true}, true)
	start := call(t, s, "popcorn_start", fields{"path": repo}, false)
	if start["initialized"] != false || start["aws_contacted"] != false {
		t.Fatal(start)
	}
	r := call(t, s, "popcorn_assess", fields{"source": "demo"}, false)
	if r["counts"].(fields)["IMPACTED"] != float64(1) || r["coverage"].(fields)["synthetic"] != true || r["history_saved"] != false {
		t.Fatal(r)
	}
	for _, dir := range []string{h, repo} {
		if entries, _ := os.ReadDir(dir); len(entries) > 0 {
			t.Fatalf("unexpected demo side effects in %s: %v", dir, entries)
		}
	}
	id := r["assessment_id"]
	rec := call(t, s, "popcorn_recommend", fields{"assessment_id": id}, false)
	if len(rec["review_candidates"].([]any)) != 3 || rec["capacity"].(fields)["estimated_scp_slots"] != float64(1) {
		t.Fatal(rec)
	}
	call(t, s, "popcorn_investigate", fields{"assessment_id": id, "trace_repo": true}, true)
	inv := call(t, s, "popcorn_investigate", fields{"assessment_id": id}, false)
	data, _ := json.Marshal(inv)
	if !strings.Contains(string(data), "network-ci") || strings.Contains(string(data), "140.82") || strings.Contains(string(data), "request_parameters") {
		t.Fatal(string(data))
	}
	call(t, s, "popcorn_changes_since", fields{"remember": true}, true)
	remembered := call(t, s, "popcorn_changes_since", fields{"assessment_id": id, "remember": true}, false)
	if remembered["history_saved"] != true || remembered["status"] != "NO_BASELINE" {
		t.Fatal("expected a new local summary")
	}
	call(t, s, "popcorn_init", fields{"demo": true}, true)
	call(t, s, "popcorn_init", fields{"demo": true, "approved": true}, false)
	call(t, s, "popcorn_init", fields{"demo": true, "approved": true, "force": true}, true)
	call(t, s, "popcorn_configure", fields{"safety_confirmed": true}, true)
	call(t, s, "popcorn_compile", fields{}, true)
	call(t, s, "popcorn_configure", fields{"approved": true, "safety_confirmed": true, "kernels": rec["review_candidates"]}, false)
	p := call(t, s, "popcorn_prepare_change", fields{"terraform_root": "."}, false)
	if len(p["files"].(fields)) != 6 || p["deployment"] != "UNKNOWN" {
		t.Fatal(p)
	}
	waiver := fields{"kernel": "aws/block-default-vpc-creation", "principals": []string{"arn:aws:iam::111122223333:role/network-ci"}, "owner": "network", "ticket": "NET-22", "target": "sandbox", "approved": true}
	call(t, s, "popcorn_draft_waiver", waiver, true)
	waiver["days"] = 7
	call(t, s, "popcorn_draft_waiver", waiver, false)
	returning := call(t, s, "popcorn_start", fields{"path": repo}, false)
	saved := returning["workspace"].(fields)
	if saved["deployment"] != "UNKNOWN" || saved["workspace_exceptions"].(fields)["expiring_in_7_days"] != float64(1) || returning["options"] != nil {
		t.Fatal("expected active workspace summary with expiring exception")
	}
	call(t, s, "popcorn_start", fields{"path": t.TempDir()}, false)
	call(t, s, "popcorn_recommend", fields{"assessment_id": id}, true)
}

func TestAccessIsExplicitScopedAndRedacted(t *testing.T) {
	h := privateHome(t)
	file := filepath.Join(h, "profiles")
	writeTest(t, file, "[default]\naws_secret_access_key = secret-value\n[profile audit]\ncredential_process = do-not-run\n[sso-session corp]\n")
	t.Setenv("AWS_CONFIG_FILE", file)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(h, "none"))
	s := &Server{Plugin: true}
	calls := 0
	s.discover = func(ctx context.Context, o awsorg.DiscoveryOptions) (*awsorg.DiscoveryReport, error) {
		calls++
		if o.Profile != "audit" {
			return nil, errors.New("helper failed with secret-value")
		}
		return &awsorg.DiscoveryReport{OrgID: "o-example999", Targets: []awsorg.DiscoveredTarget{{Name: "Sandbox", Slug: "sandbox", IsCanaryCandidate: true, AWSTargetID: "ou-abcd-aabbccdd", Accounts: []string{"111122223333"}}}, Trails: []awsorg.DiscoveredTrail{{Name: "trail", IsOrganizationTrail: true, S3URI: "s3://example/{account}/events.json.gz"}}}, nil
	}
	profiles := call(t, s, "popcorn_check_access", fields{}, false)
	b, _ := json.Marshal(profiles)
	if calls != 0 || string(b) == "" || strings.Contains(string(b), "secret-value") || len(profiles["profiles"].([]any)) != 2 {
		t.Fatal(profiles)
	}
	r := call(t, s, "popcorn_check_access", fields{"connect": true, "aws_profile": "audit"}, false)
	if r["status"] != "DISCOVERED" || r["suggested_target"].(fields)["id"] != "sandbox" || r["log_read"] != "UNTESTED" || s.access.Parameters["allowed_regions"] != nil {
		t.Fatal(r)
	}
	call(t, s, "popcorn_assess", fields{"source": "aws", "target": "sandbox"}, true)
	call(t, s, "popcorn_assess", fields{"source": "aws", "allow_aws": true}, true)
	call(t, s, "popcorn_assess", fields{"source": "aws", "target": "unapproved", "allow_aws": true}, true)
	s.checked = time.Now().Add(-16 * time.Minute)
	call(t, s, "popcorn_assess", fields{"source": "aws", "target": "sandbox", "allow_aws": true}, true)
	failed := call(t, s, "popcorn_check_access", fields{"connect": true, "aws_profile": "bad"}, false)
	b, _ = json.Marshal(failed)
	if strings.Contains(string(b), "secret-value") || s.access != nil {
		t.Fatal(failed)
	}
}

func TestExportTraceAndScopedHistory(t *testing.T) {
	privateHome(t)
	repo := t.TempDir()
	logs := filepath.Join(t.TempDir(), "events.json")
	if err := simulator.WriteSyntheticDemoFile(logs, time.Time{}); err != nil {
		t.Fatal(err)
	}
	writeTest(t, filepath.Join(repo, "network.tf"), "# workload\nrole = \"network-ci\" # secret-value")
	writeTest(t, filepath.Join(repo, "private.tfvars"), "network-ci")
	if err := os.Symlink(filepath.Join(repo, "network.tf"), filepath.Join(repo, "escape.tf")); err != nil {
		t.Fatal(err)
	}
	s := &Server{Plugin: true}
	args := fields{"source": "export", "events_path": logs, "accounts": []string{"111122223333"}, "remember": true}
	r := call(t, s, "popcorn_assess", args, false)
	if r["coverage"].(fields)["verified"] != false || len(r["recommendation"].(fields)["review_candidates"].([]any)) != 0 || r["history_saved"] != true {
		t.Fatal(r)
	}
	if r["needs_input"].(fields)["aws/restrict-regions"] == nil {
		t.Fatal(r["needs_input"])
	}
	call(t, s, "popcorn_start", fields{"path": repo}, false)
	tr := call(t, s, "popcorn_investigate", fields{"assessment_id": r["assessment_id"], "trace_repo": true}, false)
	refs := tr["candidate_references"].([]any)
	if len(refs) != 1 || refs[0].(fields)["file"] != "network.tf" || refs[0].(fields)["line"] != float64(2) {
		t.Fatal(refs)
	}
	dir, _ := historyDir(s.last.scope)
	files, err := historyFiles(dir)
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	history, _ := os.ReadFile(files[0])
	for _, v := range []string{"network-ci", "111122223333", logs, "arn:", "secret-value"} {
		if strings.Contains(string(history), v) {
			t.Fatal("identifier in history", v)
		}
	}
	if fi, _ := os.Stat(files[0]); fi.Mode().Perm() != 0600 {
		t.Fatal(fi.Mode())
	}
	first := call(t, s, "popcorn_changes_since", fields{"assessment_id": r["assessment_id"]}, false)
	if first["status"] != "NO_BASELINE" {
		t.Fatal(first)
	}
	raw, _ := os.ReadFile(logs)
	writeTest(t, logs, strings.ReplaceAll(string(raw), "CreateDefaultVpc", "CreateVpc"))
	s = &Server{Plugin: true}
	args["remember"] = false
	r = call(t, s, "popcorn_assess", args, false)
	diff := call(t, s, "popcorn_changes_since", fields{"assessment_id": r["assessment_id"]}, false)
	if diff["status"] != "COMPARED" || diff["changed"].(fields)["aws/block-default-vpc-creation"] == nil {
		t.Fatal(diff)
	}
	args["days"] = 14
	r = call(t, s, "popcorn_assess", args, false)
	diff = call(t, s, "popcorn_changes_since", fields{"assessment_id": r["assessment_id"]}, false)
	if diff["status"] != "NO_BASELINE" {
		t.Fatal("mixed scopes")
	}
}

func TestScheduleIsOnlyAPreviewAndPinsScope(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("unsupported scheduler")
	}
	privateHome(t)
	s := &Server{Plugin: true}
	repo := t.TempDir()
	call(t, s, "popcorn_start", fields{"path": repo}, false)
	call(t, s, "popcorn_init", fields{"demo": true, "approved": true}, false)
	call(t, s, "popcorn_schedule", fields{"cadence": "daily"}, true)
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mode = "aws"
	if err := cfg.Save(""); err != nil {
		t.Fatal(err)
	}
	plan := call(t, s, "popcorn_schedule", fields{"cadence": "weekly"}, false)
	for path := range plan["files"].(fields) {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("unexpected install")
		}
	}
	key, err := scheduleScope(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Reassess(context.Background(), s.ConfigPath, key); err != nil {
		t.Fatal(err)
	}
	latest := call(t, s, "popcorn_changes_since", fields{}, false)
	if latest["latest"] == nil {
		t.Fatal(latest)
	}
	cfg.Targets[0].Accounts = append(cfg.Targets[0].Accounts, "444455556666")
	if err := cfg.Save(""); err != nil {
		t.Fatal(err)
	}
	if err := Reassess(context.Background(), s.ConfigPath, key); err == nil {
		t.Fatal("scope expanded without approval")
	}
	cfg.Logs.Backend = "ATHENA"
	cfg.Logs.Athena = config.AthenaConfig{Database: "db", Table: "table", OutputS3URI: "s3://example/"}
	if err := cfg.Save(""); err != nil {
		t.Fatal(err)
	}
	call(t, s, "popcorn_assess", fields{"source": "workspace", "allow_aws": true}, true)
	for _, tool := range []string{"popcorn_dry_run", "popcorn_status", "popcorn_inspect_hits", "popcorn_configure", "popcorn_prepare_change"} {
		for _, args := range []string{`{}`, `{"allow_aws":true,"approved":true}`} {
			text, failed := s.callTool(context.Background(), tool, json.RawMessage(args))
			if !failed || !strings.Contains(text, "allow_") {
				t.Fatalf("missing read or cost approval for %s", tool)
			}
		}
	}
}

func TestVerifiedLocalAssessmentKeepsEvidenceScoped(t *testing.T) {
	privateHome(t)
	dir := t.TempDir()
	events := filepath.Join(dir, "events.json")
	end := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := simulator.WriteSyntheticDemoFile(events, end); err != nil {
		t.Fatal(err)
	}
	delivery := filepath.Join(dir, "delivery.json")
	data, err := json.Marshal(simulator.CoverageEvidence{
		Source: events, From: end.AddDate(0, 0, -30), Through: end, Accounts: []string{"111122223333", "888888888888"},
		AllRegions: true, GlobalServices: true, AllManagementEvents: true, DeliveryHealthy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeTest(t, delivery, string(data))
	s := &Server{Plugin: true}
	args := fields{"source": "export", "events_path": events, "coverage_file": delivery, "accounts": []string{"111122223333"}, "as_of": end.Format(time.RFC3339), "pack": "day-1-quick-wins"}
	assessment := call(t, s, "popcorn_assess", args, false)
	coverage := assessment["coverage"].(fields)
	if coverage["verified"] != true || coverage["delivery_evidence"] != nil || len(assessment["recommendation"].(fields)["review_candidates"].([]any)) != 3 {
		t.Fatalf("expected only the scoped, verified results, got %v", coverage)
	}
	// The user can ask to remember or investigate the result after the export has gone away.
	if err := os.Remove(events); err != nil {
		t.Fatal(err)
	}
	call(t, s, "popcorn_changes_since", fields{"assessment_id": assessment["assessment_id"], "remember": true}, false)
	call(t, s, "popcorn_investigate", fields{"assessment_id": assessment["assessment_id"]}, false)
}
