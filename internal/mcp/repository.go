package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/popcornsecurity/popcorn/internal/app"
)

// openRepo binds this stdio session to a checkout. Inspect filenames only.
// Never execute repository code, clone a remote, or read state or tfvars.
func (s *Server) openRepo(path string) (any, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("supply the absolute local path of the infrastructure checkout")
	}
	root, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() || root == "/" {
		return nil, fmt.Errorf("choose an infrastructure repository directory")
	}
	dirs := map[string]bool{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "vendor") {
			return fs.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if strings.HasSuffix(p, ".tf") || strings.HasSuffix(p, ".tf.json") || d.Name() == "terragrunt.hcl" {
			rel, err := filepath.Rel(root, filepath.Dir(p))
			if err != nil {
				return err
			}
			dirs[rel] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	candidates := []string{}
	for d := range dirs {
		candidates = append(candidates, d)
	}
	sort.Strings(candidates)
	cfg := filepath.Join(root, "popcorn.yaml")
	fi, err := os.Lstat(cfg)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if fi != nil && !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("popcorn.yaml must be a regular file in this checkout")
	}
	if s.Repo != "" && s.Repo != root {
		s.resetSession()
	}
	s.Repo = root
	s.ConfigPath = cfg
	next := "Explore with popcorn_check_access and popcorn_assess. Initialize only when the user wants to persist rollout files."
	if fi != nil {
		next = "Use popcorn_start for a local summary. Status can query live logs. Do not overwrite configuration."
	}
	return map[string]any{"repository": root, "config_path": cfg, "initialized": fi != nil, "terraform_directories": candidates, "next": next + " Inspect the repository's provider aliases and pipeline to select the Organizations Terraform root. Candidates can include reusable modules."}, nil
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
var providerIdentifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]*$`)

type changeArgs struct {
	TerraformRoot string `json:"terraform_root"`
	ProviderAlias string `json:"provider_alias"`
	WithAlerting  bool   `json:"with_alerting"`
}

func confined(root, rel string) error {
	if !filepath.IsLocal(rel) {
		return fmt.Errorf("path outside the selected checkout: %s", rel)
	}
	p := root
	for _, part := range strings.Split(filepath.Clean(rel), string(os.PathSeparator)) {
		p = filepath.Join(p, part)
		info, err := os.Lstat(p)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink in %s", rel)
		}
	}
	return nil
}

// repoChange returns exact file content to the host agent. Only the host
// edits Terraform, using its normal diff/review/approval mechanism.
func (s *Server) repoChange(ctx context.Context, svc *app.App, args changeArgs, check bool) (any, error) {
	if s.Repo == "" {
		return nil, fmt.Errorf("select the user's checkout with popcorn_open_repo first")
	}
	if err := confined(s.Repo, args.TerraformRoot); err != nil {
		return nil, err
	}
	tfroot := filepath.Clean(args.TerraformRoot)
	if fi, err := os.Stat(filepath.Join(s.Repo, tfroot)); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("select an existing Terraform root relative to the checkout")
	}
	if !svc.Config.SafetyConfirmed {
		return nil, fmt.Errorf("confirm target and recovery roles before preparing a repository change")
	}
	var status *app.RolloutStatus
	if !check {
		var err error
		status, err = svc.Status(ctx)
		if err != nil {
			return nil, err
		}
		if status.Checkpoint != app.CheckpointPreflightPR && status.Checkpoint != app.CheckpointRolloutLadder {
			return nil, fmt.Errorf("review popcorn_status first: %s", status.NextPrompt)
		}
	}
	id := svc.Config.ActiveTarget
	if !identifier.MatchString(id) || args.ProviderAlias != "" && !providerIdentifier.MatchString(args.ProviderAlias) {
		return nil, fmt.Errorf("invalid target slug or AWS provider alias")
	}
	name := "popcorn_" + strings.ReplaceAll(id, "-", "_")
	module := filepath.Join(tfroot, "modules", name)
	if err := confined(s.Repo, module); err != nil {
		return nil, err
	}
	receipt, _, bundle, err := svc.PreviewReceipt(id, filepath.Join(s.Repo, module), args.WithAlerting)
	if err != nil {
		return nil, err
	}
	source, provider := "source", ""
	if args.ProviderAlias != "" {
		source = "source   "
		provider = fmt.Sprintf("  providers = { aws = aws.%s }\n", args.ProviderAlias)
	}
	wiring := fmt.Sprintf("# Generated by Popcorn. Review before applying.\nmodule %q {\n  %s = %q\n%s}\n", name, source, "./modules/"+name, provider)
	files := map[string]string{filepath.Join(tfroot, name+".tf"): wiring}
	for rel, data := range bundle {
		files[filepath.Join(module, rel)] = string(data)
	}
	var distinct, existing []string
	for rel, data := range files {
		if err := confined(s.Repo, rel); err != nil {
			return nil, err
		}
		current, err := os.ReadFile(filepath.Join(s.Repo, rel))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err != nil || !bytes.Equal(current, []byte(data)) {
			distinct = append(distinct, rel)
			if err == nil {
				existing = append(existing, rel)
			}
		}
	}
	// Detect stale policies as well as extra HCL in the generated module.
	var stale []string
	err = filepath.WalkDir(filepath.Join(s.Repo, module), func(p string, d fs.DirEntry, err error) error {
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".terraform" {
			return fs.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(s.Repo, p)
		if err != nil {
			return err
		}
		if _, ok := files[rel]; !ok && (strings.HasSuffix(rel, ".tf") || strings.HasSuffix(rel, ".json")) {
			stale = append(stale, rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(distinct)
	sort.Strings(existing)
	if check {
		if len(distinct)+len(stale) > 0 {
			return nil, fmt.Errorf("checkout differs from the proposed change: missing or changed %v, extra files %v", distinct, stale)
		}
		return map[string]any{"status": "FILES_MATCH", "deployment": "UNKNOWN", "checked_files": len(files), "next": "Review the repository diff and run its Terraform validation and plan. Use popcorn_verify only after the user's pipeline applies the change."}, nil
	}
	return map[string]any{"status": "PROPOSED", "coverage": status.Coverage, "deployment": "UNKNOWN", "repository": s.Repo, "terraform_root": tfroot, "files": files, "changes": distinct, "existing_files_to_review": existing, "extra_files_to_review": stale, "receipt": receipt.FormatText(), "next": "Use your editor to add these exact files to the checkout. Check existing wiring and preserve unrelated edits. Ask about collisions. Run popcorn_check_change with identical arguments and show the diff. Do not apply."}, nil
}

func (s *Server) repoTool(ctx context.Context, svc *app.App, raw json.RawMessage, check bool) (any, error) {
	var args changeArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	return s.repoChange(ctx, svc, args, check)
}
