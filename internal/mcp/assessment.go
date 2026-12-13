package mcp

import (
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/popcornsecurity/popcorn/internal/app"
	"github.com/popcornsecurity/popcorn/internal/compiler"
	"github.com/popcornsecurity/popcorn/internal/config"
	"github.com/popcornsecurity/popcorn/internal/kernel"
	"github.com/popcornsecurity/popcorn/internal/simulator"
	"github.com/popcornsecurity/popcorn/internal/waiver"
)

type scanArgs struct {
	scheduleKey string
	Source      string
	Target      string
	Pack        string
	Kernels     []string
	Days        *int
	AsOf        *string  `json:"as_of"`
	Regions     []string `json:"approved_regions"`
	Export      string   `json:"events_path"`
	Accounts    []string
	Coverage    string `json:"coverage_file"`
	AllowAWS    bool   `json:"allow_aws"`
	AllowAthena bool   `json:"allow_athena"`
	Remember    bool
}

type assessment struct {
	id      string
	cfg     *config.Config
	target  *config.TargetConfig
	catalog *kernel.Catalog
	waivers *waiver.WaiverSet
	report  *simulator.SimulationReport
	summary snapshot
	scope   string
	export  bool
}

func localFile(path string) error {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "*?[]{}") {
		return fmt.Errorf("choose one absolute local file without wildcards")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("select an existing regular local file")
	}
	return nil
}

func (s *Server) workspaceConfig() (*config.Config, error) {
	if s.Repo == "" {
		return nil, fmt.Errorf("select a checkout with popcorn_start(path) first")
	}
	if err := confined(s.Repo, "popcorn.yaml"); err != nil {
		return nil, err
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	for _, rel := range []string{cfg.WaiversDir, cfg.OutputDir, cfg.Logs.CoverageFile, cfg.Kernels.Source} {
		if rel != "" {
			if err := confined(s.Repo, rel); err != nil {
				return nil, err
			}
		}
	}
	if !cloudLogs(cfg) && cfg.Logs.EventsPath != "" {
		if err := confined(s.Repo, cfg.Logs.EventsPath); err != nil {
			return nil, fmt.Errorf("choose source export for a file outside this checkout")
		}
	}
	return cfg, nil
}

func cloudLogs(cfg *config.Config) bool {
	return cfg.Logs.Backend == "athena" || strings.HasPrefix(cfg.Logs.EventsPath, "s3://")
}

// Scratch paths keep relative files, particularly waivers, isolated from the
// host process's current directory. No config is saved during exploration.
func (s *Server) scanConfig(a scanArgs, dir string) (*config.Config, error) {
	if a.Source != "export" && (len(a.Accounts) > 0 || a.Export != "") {
		return nil, fmt.Errorf("events_path and accounts are only for source export")
	}
	var cfg *config.Config
	switch a.Source {
	case "demo":
		if a.Coverage != "" {
			return nil, fmt.Errorf("demo cannot use real delivery evidence")
		}
		cfg = config.DefaultDemoConfig("events.json")
		if err := simulator.WriteSyntheticDemoFile(filepath.Join(dir, "events.json"), time.Time{}); err != nil {
			return nil, err
		}
	case "aws":
		if s.access == nil || time.Since(s.checked) > 15*time.Minute {
			return nil, fmt.Errorf("confirm the profile and refresh popcorn_check_access with connect=true before reading logs")
		}
		if a.Target == "" {
			return nil, fmt.Errorf("select a discovered target explicitly")
		}
		copyCfg := *s.access
		copyCfg.Parameters = maps.Clone(s.access.Parameters)
		copyCfg.Targets = slices.Clone(s.access.Targets)
		cfg = &copyCfg
	case "workspace":
		c, err := s.workspaceConfig()
		if err != nil {
			return nil, err
		}
		cfg = c
		if a.scheduleKey != "" {
			key, err := scheduleScope(c)
			if err != nil || key != a.scheduleKey {
				return nil, fmt.Errorf("scheduled scope changed")
			}
		}
		if a.Coverage != "" {
			return nil, fmt.Errorf("use the workspace's configured delivery evidence or change it with popcorn_configure")
		}
		if cfg.Kernels.Source != "embedded" {
			return nil, fmt.Errorf("review custom SQL catalogs separately using popcorn_dry_run. Automatic assessment uses only embedded rules")
		}
		if cfg.Mode == "demo" && cloudLogs(cfg) {
			return nil, fmt.Errorf("a synthetic workspace cannot query AWS")
		}
		if !cloudLogs(cfg) && cfg.Logs.EventsPath != "" {
			if err := localFile(cfg.ResolvePath(cfg.Logs.EventsPath)); err != nil {
				return nil, err
			}
		}
	case "export":
		if err := localFile(a.Export); err != nil {
			return nil, err
		}
		if len(a.Accounts) == 0 || a.Target != "" && a.Target != "export" {
			return nil, fmt.Errorf("provide explicit member account IDs for the export. Omit target")
		}
		for _, v := range a.Accounts {
			if len(v) != 12 || strings.Trim(v, "0123456789") != "" {
				return nil, fmt.Errorf("use 12-digit member account IDs")
			}
		}
		cfg = &config.Config{Mode: "export", ActiveTarget: "export", Logs: config.LogConfig{Backend: "duckdb", EventsPath: a.Export}, Targets: []config.TargetConfig{{ID: "export", Name: "Local export", AWSTargetID: "export", Accounts: a.Accounts}}}
	default:
		return nil, fmt.Errorf("choose demo, aws, export or workspace")
	}
	if a.Source != "workspace" {
		cfg.ConfigPath = filepath.Join(dir, "popcorn.yaml")
	}
	if a.Coverage != "" {
		if err := localFile(a.Coverage); err != nil {
			return nil, err
		}
		cfg.Logs.CoverageFile = a.Coverage
	}
	if cloudLogs(cfg) && !a.AllowAWS {
		return nil, fmt.Errorf("confirm the target and AWS log read before setting allow_aws")
	}
	if cfg.Logs.Backend == "athena" && !a.AllowAthena {
		return nil, fmt.Errorf("confirm query costs and result writes to %s before setting allow_athena", cfg.Logs.Athena.OutputS3URI)
	}
	cfg.ApplyDefaults()
	t, err := cfg.Target(a.Target)
	if err != nil {
		return nil, err
	}
	if len(a.Regions) > 0 {
		t.Parameters = maps.Clone(t.Parameters)
		if t.Parameters == nil {
			t.Parameters = map[string]any{}
		}
		t.Parameters["allowed_regions"] = a.Regions
	}
	return cfg, nil
}

func (s *Server) assess(ctx context.Context, a scanArgs) (any, error) {
	s.last = nil
	dir, err := os.MkdirTemp("", "popcorn-assess-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	cfg, err := s.scanConfig(a, dir)
	if err != nil {
		return nil, err
	}
	svc, err := app.FromConfig(ctx, cfg, app.Options{})
	if err != nil {
		return nil, err
	}
	if err := setWindow(svc, a.Days, a.AsOf); err != nil {
		return nil, err
	}
	if svc.Sim == nil {
		return nil, fmt.Errorf("no readable source configured. Check trail home region or use a scoped export")
	}
	t, err := cfg.Target(a.Target)
	if err != nil {
		return nil, err
	}
	if len(t.Accounts) == 0 {
		return nil, fmt.Errorf("no member accounts in this target. Choose a nonempty target")
	}
	var rules []*kernel.Kernel
	if a.Pack == "" && len(a.Kernels) == 0 {
		if cfg.Mode == "demo" {
			a.Pack = "day-1-quick-wins"
		}
		rules, err = svc.Catalog.ListKernels(a.Pack)
	} else {
		var packs []string
		if a.Pack != "" {
			packs = []string{a.Pack}
		}
		rules, err = svc.Catalog.ResolveSelection(a.Kernels, packs, nil)
	}
	if err != nil {
		return nil, err
	}
	params := cfg.EffectiveParameters(t.ID)
	var ids []string
	needs := map[string]string{}
	for _, k := range rules {
		if _, err := k.RenderMatcherSQL(params); err != nil {
			needs[k.ID] = err.Error()
			continue
		}
		ids = append(ids, k.ID)
	}
	if len(ids) == 0 {
		return fields{"status": "INPUT_NEEDED", "needs_input": needs}, nil
	}
	report, err := svc.SimulateTarget(ctx, t.ID, ids, "")
	if err != nil {
		if cloudLogs(cfg) {
			return nil, scanFailure(err, cfg.Logs.Backend)
		}
		return nil, fmt.Errorf("check the local export and delivery record formats: %w", err)
	}
	ws, err := svc.LoadWaivers()
	if err != nil {
		return nil, err
	}
	out := &assessment{id: rand.Text(), cfg: cfg, target: t, catalog: svc.Catalog, report: report, waivers: ws, export: a.Source == "export"}
	if report.Coverage.Synthetic {
		report.Coverage.SourceLocation = "synthetic://popcorn"
	}
	counts := map[simulator.Verdict]int{}
	items := make([]fields, 0, len(report.Results))
	for i := range report.Results {
		r := &report.Results[i]
		counts[r.Verdict]++
		for j := range r.SampleHits {
			h := &r.SampleHits[j]
			h.SourceIP, h.RequestParams, h.UserAgent = "", "", ""
		}
		items = append(items, fields{"id": r.KernelID, "title": r.Title, "confidence": r.Confidence, "verdict": r.Verdict, "unwaived": r.UnwaivedHits, "waived": r.WaivedHits, "exempt": r.ExemptHits})
	}
	// Don't retain duplicated samples, SQL or raw playbooks in session reports.
	report.ConflictCards, report.CleanBatch, report.QuerySQL = nil, nil, ""
	// Keep the coverage verdict, interval, observed and missing accounts, and warnings.
	// Raw evidence can contain unrelated accounts. Per-region rows can swamp chat.
	report.Coverage.Evidence, report.Coverage.Observations = nil, nil
	out.scope = historyKey(cfg, t, params)
	out.summary = out.snapshot()
	res := fields{"assessment_id": out.id, "source": a.Source, "target": t.ID, "target_id": t.AWSTargetID, "accounts": t.Accounts, "coverage": report.Coverage, "counts": counts, "findings": items, "needs_input": needs, "recommendation": out.recommend(5), "workloads": out.groups(""), "history_saved": false, "deployment": "UNKNOWN", "waivers": out.waiverReview()}
	if r, ok := params["allowed_regions"]; ok {
		res["region_rule_assumption"] = r
	}
	if out.export {
		res["limitation"] = "Export scope supplied by the user. Organization membership, management-account exemptions and attachment capacity are unverified."
	}
	if a.Remember {
		if err := saveSnapshot(out.scope, out.summary); err != nil {
			res["history_error"] = err.Error()
		} else {
			res["history_saved"] = true
		}
	}
	s.last = out
	return res, nil
}

func scanFailure(err error, backend string) error {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "expired"), strings.Contains(msg, "sso"), strings.Contains(msg, "credential"):
		return fmt.Errorf("renew the selected local AWS session and retry. Never share access keys")
	case strings.Contains(msg, "evidence"), strings.Contains(msg, "coverage"):
		return fmt.Errorf("check the workspace delivery record and interval")
	case backend == "athena":
		return fmt.Errorf("Athena scan incomplete. Check table schema, workgroup, query permissions and output prefix. An approved S3 source or local export also works")
	case strings.Contains(msg, "httpfs"):
		return fmt.Errorf("DuckDB needs the httpfs extension for S3. Check extension availability or choose a local export")
	default:
		return fmt.Errorf("S3 scan incomplete. Check the trail path, bucket listing, object reads and KMS access. A scoped local export also works")
	}
}

// Rank only positive evidence for review. Existing selections, deferrals and
// exceptions are never silently carried into a new batch.
func (a *assessment) recommend(limit int) fields {
	c := a.report.Coverage
	t := a.target
	existing, _ := a.catalog.ResolveSelection(t.Kernels, t.Packs, nil)
	configured := map[string]bool{}
	for _, k := range existing {
		configured[k.ID] = true
	}
	blocked := map[string]string{}
	var candidates []*kernel.Kernel
	for _, r := range a.report.Results {
		k, _ := a.catalog.GetKernel(r.KernelID)
		switch {
		case !c.Verified || r.Verdict != simulator.VerdictNoImpact || r.Confidence != kernel.ConfidenceExact:
			blocked[k.ID] = string(r.Verdict)
		case k.Target != kernel.TargetSCP:
			blocked[k.ID] = "RCP preview requires separate review"
		case configured[k.ID] || slices.Contains(t.DeferredKernels, k.ID):
			blocked[k.ID] = "already selected or deferred"
		case len(a.waivers.ActiveForKernelAndTarget(k.ID, t.ID, t.AWSTargetID, t.Accounts, nil)) > 0:
			blocked[k.ID] = "review active exception"
		case !a.export && t.AvailableSlots("scp", a.cfg.Budget.MaxAttachments) == 0:
			blocked[k.ID] = "no available attachment slots"
		default:
			candidates = append(candidates, k)
		}
	}
	starter, _ := a.catalog.GetPack("day-1-quick-wins")
	score := func(k *kernel.Kernel) int {
		n := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}[k.Severity]
		if starter != nil && slices.Contains(starter.Kernels, k.ID) {
			n += 10
		}
		return n
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		x, y := candidates[i], candidates[j]
		if score(x) != score(y) {
			return score(x) > score(y)
		}
		if x.ByteCost != y.ByteCost {
			return x.ByteCost < y.ByteCost
		}
		return x.ID < y.ID
	})
	var chosen []*kernel.Kernel
	ids := []string{}
	result := fields{"assessment_id": a.id, "excluded": blocked, "basis": "Exact SCPs with no historical matches in the covered sample. Starter protections first, then severity and size. Confirm existing controls and recovery access before rollout.", "capacity": "unverified", "synthetic": c.Synthetic}
	for _, k := range candidates {
		if len(chosen) >= limit {
			blocked[k.ID] = "later batch"
			continue
		}
		if !a.export && len(a.cfg.BreakGlassPrincipals) > 0 {
			p, err := compiler.Compile(compiler.CompileInput{Target: *t, Kernels: append(chosen, k), Parameters: a.cfg.EffectiveParameters(t.ID), ActiveWaivers: a.waivers, BreakGlassPrincipals: a.cfg.BreakGlassPrincipals, Budget: a.cfg.Budget})
			if err != nil {
				blocked[k.ID] = "compiler check: " + err.Error()
				continue
			}
			result["capacity"] = fields{"additional_batch_only": true, "estimated_scp_slots": p.SCPSlotsUsed, "free_before": p.SCPSlotsAvailable, "bytes": p.TotalBytesUsed, "recovery_access_tested": false}
		}
		chosen = append(chosen, k)
		ids = append(ids, k.ID)
	}
	result["review_candidates"] = ids
	switch {
	case !c.Verified:
		result["next"] = "Investigate observed matches now. Reconcile missing accounts and delivery for a fixed historical interval before treating quiet rules as candidates."
	case c.Synthetic:
		result["next"] = "Synthetic exercise only. Trace the matched caller or ask to check a real environment."
	case len(ids) > 0:
		result["next"] = "Offer a proposal for these rules. Check existing controls and confirm the target and recovery principals first."
	default:
		result["next"] = "Review observed conflicts, existing controls and evidence gaps. No new batch recommended."
	}
	return result
}

func (a *assessment) waiverReview() []fields {
	var notices []fields
	for _, w := range a.waivers.All {
		if !w.AppliesToTarget(a.target.ID, a.target.AWSTargetID, a.target.Accounts) {
			continue
		}
		state := "active"
		if w.IsExpired(a.summary.Saved) {
			state = "expired"
		} else if w.IsExpiringSoon(a.summary.Saved, 0) {
			state = "expiring soon"
		}
		noHits := false
		for _, r := range a.report.Results {
			if r.KernelID == w.Kernel && r.Verdict == simulator.VerdictNoImpact && a.report.Coverage.Verified {
				noHits = true
			}
		}
		if state != "active" || noHits {
			notices = append(notices, fields{"id": w.ID, "kernel": w.Kernel, "state": state, "expires_at": w.ExpiresAt, "review_removal": noHits, "note": "Verify the workload before removing an exception. Regenerate and deploy the policy through CI."})
		}
	}
	return notices
}
