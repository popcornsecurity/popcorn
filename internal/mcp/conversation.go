package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/popcornsecurity/popcorn/internal/config"
	awsorg "github.com/popcornsecurity/popcorn/internal/org/aws"
	"github.com/popcornsecurity/popcorn/internal/waiver"
)

// State belongs only to this stdio connection. No credentials are cached here.
type conversation struct {
	access   *config.Config
	checked  time.Time
	last     *assessment
	discover func(context.Context, awsorg.DiscoveryOptions) (*awsorg.DiscoveryReport, error)
}

func (s *Server) resetSession() {
	s.access, s.last = nil, nil
}

func assistantSchemas() []fields {
	flag := func(d string) fields { return fields{"type": "boolean", "description": d} }
	list := func(d string) fields {
		return fields{"type": "array", "description": d, "items": fields{"type": "string"}}
	}
	scan := fields{
		"source":           fields{"type": "string", "enum": []string{"demo", "aws", "workspace", "export"}, "description": "demo never touches AWS or your repo. aws uses the last approved discovery. workspace reads saved settings. export reads one local file."},
		"target":           stringField("Approved target ID or slug. Required for aws. Defaults to active workspace target or demo sandbox."),
		"pack":             stringField("Optional pack. Without a selection, assess all applicable rules, or four starter rules in demo."),
		"kernels":          list("Specific supported rule IDs, optionally combined with pack."),
		"days":             fields{"type": "integer", "minimum": 1, "maximum": 3650},
		"as_of":            stringField("Exclusive RFC3339 end or now. Use a reconciled interval for real logs."),
		"approved_regions": list("Region allowlist for the region restriction. Never infer it from the trail region."),
		"events_path":      stringField("export only. Absolute path of a user-selected JSON, JSONL, .gz or Parquet CloudTrail export."),
		"accounts":         list("export only. Explicit 12-digit AWS account IDs."),
		"coverage_file":    stringField("Optional existing independently reconciled JSON. Absolute for export or aws. Never fabricate evidence."),
		"allow_aws":        flag("Only after approval for this target and AWS log read. May return account IDs and role names."),
		"allow_athena":     flag("Approve configured Athena query cost and result writes to the displayed S3 prefix."),
		"remember":         flag("Only on opt-in. Save a private aggregate snapshot on this computer for comparison across assistants."),
	}
	tools := []fields{
		schema("popcorn_start", "Start or resume locally. No AWS requests, edits or scans. Skip for a direct demo. Offer one relevant next action.", fields{
			"path":   stringField("Optional absolute path to the selected infrastructure checkout. Never guess a repo."),
			"intent": fields{"type": "string", "enum": []string{"explore", "demo", "investigate", "remediate", "rollout", "review", "return"}},
		}),
		schema("popcorn_check_access", "List local profile names only by default. With confirmed profile and connect=true, read Organizations, IAM and trail metadata. Does not read events or write configuration.", fields{
			"connect":     flag("The user authorized AWS discovery with the selected profile."),
			"aws_profile": stringField("Local profile name. Omit only for an explicitly approved default credential chain."),
			"aws_region":  stringField("Trail home region, default us-east-1."),
		}),
		schema("popcorn_assess", "Evaluate a question before setup or replay the synthetic demo. Returns impact, coverage gaps and a first recommendation. No checkout changes. Run once, reuse assessment_id.", scan, "source"),
		schema("popcorn_recommend", "Rank review candidates and explain exclusions from the current assessment. No new query, edits or approvals.", fields{
			"assessment_id": stringField("ID from popcorn_assess"),
			"limit":         fields{"type": "integer", "minimum": 1, "maximum": 25},
		}, "assessment_id"),
		schema("popcorn_investigate", "Group sampled affected workloads. Optionally locate candidate source files in the selected checkout. Never returns raw event payloads or source text.", fields{
			"assessment_id": stringField("ID from popcorn_assess"),
			"kernel":        stringField("Optional single rule in that scan."),
			"trace_repo":    flag("Look for likely source locations in the user-selected checkout. Never do this on synthetic data."),
		}, "assessment_id"),
		schema("popcorn_changes_since", "Compare the last assessment with private saved summaries, or read prior workspace snapshots without a scan. Never infers deployment.", fields{
			"assessment_id": stringField("Compare this session assessment if set. Otherwise read saved workspace history."),
			"target":        stringField("Saved workspace target if different from active target."),
			"remember":      flag("Save this session's aggregate summary only when explicitly requested. Requires assessment_id. Does not repeat log queries."),
			"since":         stringField("Optional RFC3339 baseline. Select latest retained snapshot saved at or before this time."),
		}),
		scheduleSchema(),
	}
	for _, t := range tools {
		if t["name"] != "popcorn_assess" && t["name"] != "popcorn_check_access" && t["name"] != "popcorn_changes_since" {
			t["annotations"] = fields{"readOnlyHint": true}
		}
	}
	return tools
}

func decodeArgs(raw json.RawMessage, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}

func (s *Server) assistantTool(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	switch name {
	case "popcorn_start":
		var a struct {
			Path   string
			Intent string
		}
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		return s.start(a.Path, a.Intent)
	case "popcorn_check_access":
		var a struct {
			Connect bool
			Profile string `json:"aws_profile"`
			Region  string `json:"aws_region"`
		}
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if !a.Connect {
			return fields{"profiles": profileNames(), "aws_contacted": false,
				"access_needed": fields{
					"inventory":   []string{"sts:GetCallerIdentity", "organizations:DescribeOrganization", "organizations:ListRoots", "organizations:ListOrganizationalUnitsForParent", "organizations:ListAccountsForParent"},
					"diagnostics": []string{"organizations:ListPoliciesForTarget", "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors", "iam:ListRoles"},
					"event_reads": "Separately approved S3 listing and object reads, plus decryption when required. Alternatively use an existing local export.",
				}, "next": "Confirm one profile and the trail home region for read-only discovery. Never paste credentials."}, nil
		}
		return s.checkAccess(ctx, a.Profile, a.Region)
	case "popcorn_assess":
		var a scanArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		return s.assess(ctx, a)
	case "popcorn_changes_since":
		return s.changes(raw)
	case "popcorn_schedule":
		return s.schedule(raw)
	case "popcorn_recommend":
		var a struct {
			ID    string `json:"assessment_id"`
			Limit *int
		}
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if err := s.requireLast(a.ID); err != nil {
			return nil, err
		}
		n := 5
		if a.Limit != nil {
			n = *a.Limit
		}
		if n < 1 || n > 25 {
			return nil, fmt.Errorf("limit must be between 1 and 25")
		}
		return s.last.recommend(n), nil
	default:
		var a struct {
			ID     string `json:"assessment_id"`
			Kernel string
			Trace  bool `json:"trace_repo"`
		}
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if err := s.requireLast(a.ID); err != nil {
			return nil, err
		}
		return s.investigate(a.Kernel, a.Trace)
	}
}

func (s *Server) requireLast(id string) error {
	if s.last == nil || id == "" || s.last.id != id {
		return fmt.Errorf("assessment unavailable in this session or checkout. Run popcorn_assess with the approved scope")
	}
	return nil
}

func (s *Server) start(path, intent string) (any, error) {
	next := map[string]string{
		"":            "Ask what to prevent in AWS, offer a 60-second synthetic demo, or resume an existing review.",
		"demo":        "Run popcorn_assess with source demo. No credentials or checkout required.",
		"explore":     "Use popcorn_check_access for local profile names. Confirm the profile before connecting.",
		"investigate": "Match the problem to supported rules with popcorn_list_kernels, then assess just those rules.",
		"remediate":   "Inspect the affected workload, verify likely code references, then offer a focused, separately testable fix.",
		"rollout":     "Confirm target accounts and recovery roles before preparing any files. Never apply.",
		"review":      "Inspect the diff and map supported restrictions to catalog rules. Identify any unmatched conditions.",
		"return":      "Read popcorn_changes_since for a saved workspace. Offer a fresh assessment and separate deployment verification.",
	}
	msg, ok := next[intent]
	if !ok {
		return nil, fmt.Errorf("unsupported intent")
	}
	res := fields{"next": msg, "aws_contacted": false, "initialized": false, "options": []string{"Find protections for my AWS environment", "Show a 60-second synthetic demo", "Investigate one risk or infrastructure change"}}
	if intent == "demo" {
		return res, nil
	}
	if path != "" {
		repo, err := s.openRepo(path)
		if err != nil {
			return nil, err
		}
		res["terraform_directories"] = repo.(fields)["terraform_directories"]
	}
	if s.Repo == "" {
		return res, nil
	}
	res["repository"] = s.Repo
	cfg, err := s.workspaceConfig()
	if os.IsNotExist(err) {
		return res, nil
	}
	if err != nil {
		return nil, err
	}
	ws, err := waiver.LoadDir(cfg.ResolvePath(cfg.WaiversDir), time.Now())
	if err != nil {
		return nil, err
	}
	res["initialized"] = true
	delete(res, "options")
	windowEnd := "now"
	if !cfg.Logs.AsOf.IsZero() {
		windowEnd = cfg.Logs.AsOf.UTC().Format(time.RFC3339)
	}
	res["workspace"] = fields{
		"mode": cfg.Mode, "target": cfg.ActiveTarget, "targets": targetSummaries(cfg),
		"log_backend": cfg.Logs.Backend, "log_source": cfg.Logs.EventsPath,
		"aws_profile": cfg.Logs.AWSProfile, "aws_region": cfg.Logs.AWSRegion,
		"athena": cfg.Logs.Athena, "days": cfg.Logs.WindowDays, "as_of": windowEnd,
		"safety_confirmed": cfg.SafetyConfirmed, "deployment": "UNKNOWN",
		"workspace_exceptions": fields{"active": len(ws.Active), "expiring_in_7_days": len(ws.ExpiringSoon), "expired": len(ws.Expired)},
	}
	if intent == "" {
		res["next"] = next["return"]
	}
	return res, nil
}

// Leave account-level inventory and review fingerprints out of the greeting.
func targetSummaries(cfg *config.Config) []fields {
	targets := make([]fields, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		targets = append(targets, fields{
			"id": t.ID, "name": t.Name, "aws_target_id": t.AWSTargetID, "account_count": len(t.Accounts),
			"packs": t.Packs, "rules": t.Kernels, "deferred": t.DeferredKernels,
			"free_scp_slots": t.AvailableSlots("scp", cfg.Budget.MaxAttachments),
			"free_rcp_slots": t.AvailableSlots("rcp", cfg.Budget.MaxAttachments),
		})
	}
	return targets
}

// Read only INI section names. Never load values, invoke credential_process or
// perform SSO/instance metadata requests while the user is choosing a profile.
func profileNames() []string {
	home, _ := os.UserHomeDir()
	seen := map[string]bool{}
	for env, base := range map[string]string{"AWS_CONFIG_FILE": "config", "AWS_SHARED_CREDENTIALS_FILE": "credentials"} {
		path := os.Getenv(env)
		if path == "" {
			if home == "" {
				continue
			}
			path = filepath.Join(home, ".aws", base)
		}
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if len(line) < 3 || line[0] != '[' || line[len(line)-1] != ']' {
				continue
			}
			n := strings.TrimSpace(line[1 : len(line)-1])
			if base == "config" && n != "default" {
				if !strings.HasPrefix(n, "profile ") {
					continue
				}
				n = strings.TrimSpace(strings.TrimPrefix(n, "profile "))
			}
			if n != "" && len(n) < 256 {
				seen[n] = true
			}
		}
		f.Close()
	}
	names := []string{}
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func (s *Server) checkAccess(ctx context.Context, profile, region string) (any, error) {
	s.resetSession()
	if region == "" {
		region = "us-east-1"
	}
	discover := s.discover
	if discover == nil {
		discover = awsorg.Discover
	}
	rep, err := discover(ctx, awsorg.DiscoveryOptions{Profile: profile, Region: region})
	if err != nil {
		// SDK errors can contain credential helper output. Expose a remedy only.
		stage := "Sign in to the selected local profile or renew SSO, then retry discovery."
		for _, op := range []string{"DescribeOrganization", "ListRoots", "ListOrganizationalUnitsForParent", "ListAccountsForParent"} {
			if strings.Contains(err.Error(), op) {
				stage = "Check organizations:" + op + " with your administrator. You can also use a scoped local export."
				break
			}
		}
		return fields{"status": "DISCOVERY_INCOMPLETE", "next": stage, "alternative": "Use a local export with explicit accounts or try the synthetic demo."}, nil
	}
	cfg := config.DefaultAWSConfig(profile, region)
	rep.ApplyToConfig(cfg)
	s.access = cfg
	s.checked = time.Now()
	status, next := "DISCOVERED", "Confirm the target and log read. Run popcorn_assess with source aws and the target ID. S3 listing, object and KMS access are untested."
	if cfg.Logs.EventsPath == "" {
		status, next = "NEED_LOG_SOURCE", "Check the trail home region and DescribeTrails, use an approved export, or select Athena in an initialized workspace."
	}
	if len(cfg.Targets) == 0 {
		status, next = "NO_TARGETS", "No member OUs found. Use an export with explicit member accounts."
	}
	seen := map[string]bool{}
	for _, t := range cfg.Targets {
		for _, id := range t.Accounts {
			seen[id] = true
		}
	}
	result := fields{
		"status": status, "organization": cfg.OrgID, "profile": profile, "region": region,
		"member_accounts_in_ous": len(seen), "targets": targetSummaries(cfg),
		"trails": rep.Trails, "warnings": rep.Warnings, "log_source": cfg.Logs.EventsPath,
		"historical_coverage": "UNKNOWN", "log_read": "UNTESTED", "next": next,
		"requires_new_discovery_after": s.checked.Add(15 * time.Minute).UTC(),
	}
	for _, candidate := range rep.Targets {
		if candidate.IsCanaryCandidate && len(candidate.Accounts) > 0 {
			for _, target := range cfg.Targets {
				if target.AWSTargetID == candidate.AWSTargetID {
					result["suggested_target"] = fields{"id": target.ID, "name": target.Name, "accounts": len(target.Accounts), "basis": "Name suggests a non-production environment. Confirm the scope before reading logs."}
					return result, nil
				}
			}
		}
	}
	return result, nil
}
