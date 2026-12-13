package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/popcornsecurity/popcorn/internal/compiler"
	"github.com/popcornsecurity/popcorn/internal/config"
	"github.com/popcornsecurity/popcorn/internal/kernel"
	awsorg "github.com/popcornsecurity/popcorn/internal/org/aws"
	"github.com/popcornsecurity/popcorn/internal/simulator"
	"github.com/popcornsecurity/popcorn/internal/terraform"
	"github.com/popcornsecurity/popcorn/internal/waiver"
	popcornkernels "github.com/popcornsecurity/popcorn/popcorn-kernels"
)

type CheckpointID string

const (
	CheckpointSafetySetup   CheckpointID = "1_safety_setup"
	CheckpointScopeAndGoal  CheckpointID = "2_scope_and_goal"
	CheckpointSimulate      CheckpointID = "3_simulate"
	CheckpointResolveHits   CheckpointID = "4_resolve_hits"
	CheckpointPreflightPR   CheckpointID = "5_preflight_and_pr"
	CheckpointRolloutLadder CheckpointID = "rollout_ladder"
)

// App coordinates workspace state, Kernels, simulation backends, waivers, policy compilation, and the 5-checkpoint guided flow.
type App struct {
	Config        *config.Config
	Catalog       *kernel.Catalog
	Sim           simulator.Backend
	Now           func() time.Time
	EmbeddedSkill string
}

type Options struct {
	ConfigPath    string
	SimOverride   simulator.Backend
	Now           func() time.Time
	EmbeddedSkill string
}

// Open loads popcorn.yaml and initializes the Kernel catalog and configured simulation backend.
func Open(ctx context.Context, opts Options) (*App, error) {
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		cfgPath = "popcorn.yaml"
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}

	return FromConfig(ctx, cfg, opts)
}

// FromConfig supports ephemeral assessments as well as saved workspaces.
// The caller owns cfg and must give it an isolated base directory for relative paths.
func FromConfig(ctx context.Context, cfg *config.Config, opts Options) (*App, error) {
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var err error
	var cat *kernel.Catalog
	if cfg.Kernels.Source == "" || cfg.Kernels.Source == "embedded" {
		cat, err = kernel.LoadCatalogFromFS(popcornkernels.FS)
	} else {
		cat, err = kernel.LoadCatalogFromDir(cfg.ResolvePath(cfg.Kernels.Source))
	}
	if err != nil {
		return nil, fmt.Errorf("load kernel catalog: %w", err)
	}

	simBackend := opts.SimOverride
	if simBackend == nil {
		switch strings.ToLower(cfg.Logs.Backend) {
		case "duckdb", "":
			if cfg.Logs.EventsPath != "" {
				simBackend = simulator.NewDuckDBBackend(cfg.ResolvePath(cfg.Logs.EventsPath), cfg.Logs.AWSRegion, cfg.Logs.AWSProfile)
			}
		case "athena":
			if cfg.Logs.Athena.Database != "" && cfg.Logs.Athena.Table != "" && cfg.Logs.Athena.OutputS3URI != "" {
				simBackend, err = simulator.NewAthenaBackend(ctx, simulator.AthenaBackendConfig{
					Database:    cfg.Logs.Athena.Database,
					Table:       cfg.Logs.Athena.Table,
					WorkGroup:   cfg.Logs.Athena.WorkGroup,
					OutputS3URI: cfg.Logs.Athena.OutputS3URI,
					AWSRegion:   cfg.Logs.AWSRegion,
					AWSProfile:  cfg.Logs.AWSProfile,
				})
				if err != nil {
					return nil, err
				}
			}
		default:
			return nil, fmt.Errorf("unsupported logs.backend %q", cfg.Logs.Backend)
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &App{
		Config:        cfg,
		Catalog:       cat,
		Sim:           simBackend,
		Now:           nowFn,
		EmbeddedSkill: opts.EmbeddedSkill,
	}, nil
}

type InitOptions struct {
	ConfigPath            string
	Demo                  bool
	InstallSkill          bool
	InstallGitHubWorkflow bool
	AWSProfile            string
	AWSRegion             string
	DiscoveryClients      *awsorg.Clients
	EmbeddedSkill         string
	Now                   time.Time
}

type InitResult struct {
	Logs           config.LogConfig        `json:"logs"`
	ConfigPath     string                  `json:"config_path"`
	DemoEventsPath string                  `json:"demo_events_path,omitempty"`
	WaiversDir     string                  `json:"waivers_dir"`
	SkillPaths     []string                `json:"skill_paths,omitempty"`
	WorkflowPath   string                  `json:"workflow_path,omitempty"`
	Discovery      *awsorg.DiscoveryReport `json:"discovery,omitempty"`
}

// InitWorkspace scaffolds popcorn.yaml, waivers/, optional synthetic demo logs, and optional /popcorn Claude/Codex skill files.
func InitWorkspace(ctx context.Context, opts InitOptions) (*InitResult, error) {
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		cfgPath = "popcorn.yaml"
	}
	absCfgPath, err := filepath.Abs(cfgPath)
	if err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(absCfgPath)
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, err
	}

	res := &InitResult{
		ConfigPath: absCfgPath,
		WaiversDir: filepath.Join(baseDir, config.DefaultWaiversDir),
	}
	if err := os.MkdirAll(res.WaiversDir, 0o755); err != nil {
		return nil, err
	}

	var cfg *config.Config
	if opts.Demo {
		demoRel := filepath.ToSlash(filepath.Join("demo", "cloudtrail_events.json"))
		demoAbs := filepath.Join(baseDir, "demo", "cloudtrail_events.json")
		if err := simulator.WriteSyntheticDemoFile(demoAbs, opts.Now); err != nil {
			return nil, fmt.Errorf("write synthetic demo logs: %w", err)
		}
		cfg = config.DefaultDemoConfig(demoRel)
		res.DemoEventsPath = demoAbs
	} else {
		cfg = config.DefaultAWSConfig(opts.AWSProfile, opts.AWSRegion)
		disc, discErr := awsorg.Discover(ctx, awsorg.DiscoveryOptions{
			Profile: opts.AWSProfile,
			Region:  cfg.Logs.AWSRegion,
			Clients: opts.DiscoveryClients,
		})
		if discErr != nil {
			return nil, fmt.Errorf("AWS discovery failed (check your local profile or SSO login): %w", discErr)
		}
		disc.ApplyToConfig(cfg)
		res.Discovery = disc
	}

	res.Logs = cfg.Logs
	if err := cfg.Save(absCfgPath); err != nil {
		return nil, err
	}

	if opts.InstallSkill && strings.TrimSpace(opts.EmbeddedSkill) != "" {
		for _, relSkill := range []string{
			filepath.Join(".claude", "skills", "popcorn", "SKILL.md"),
			filepath.Join(".agents", "skills", "popcorn", "SKILL.md"),
		} {
			dest := filepath.Join(baseDir, relSkill)
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(dest, []byte(opts.EmbeddedSkill), 0o644); err != nil {
				return nil, err
			}
			res.SkillPaths = append(res.SkillPaths, dest)
		}
	}

	if opts.InstallGitHubWorkflow {
		wfDest := filepath.Join(baseDir, ".github", "workflows", "popcorn-waiver-expiry.yml")
		if err := os.MkdirAll(filepath.Dir(wfDest), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(wfDest, []byte(terraform.WaiverExpiryGitHubActionYAML()), 0o644); err != nil {
			return nil, err
		}
		res.WorkflowPath = wfDest
	}

	return res, nil
}

type TargetLadderStage struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	AWSTargetID    string   `json:"aws_target_id"`
	Accounts       []string `json:"accounts"`
	Packs          []string `json:"packs,omitempty"`
	SelectedCount  int      `json:"selected_count"`
	DeferredCount  int      `json:"deferred_count"`
	AvailableSlots int      `json:"available_scp_slots"`
	Compiled       bool     `json:"compiled"`
	Deployment     string   `json:"deployment"`
	IsActive       bool     `json:"is_active"`
}

type RolloutStatus struct {
	CoverageReview      []string                      `json:"coverage_review,omitempty"`
	Coverage            *simulator.CoverageProvenance `json:"coverage,omitempty"`
	Checkpoint          CheckpointID                  `json:"checkpoint"`
	CheckpointNumber    int                           `json:"checkpoint_number"`
	ProgressTrail       string                        `json:"progress_trail"`
	WorkspaceMode       string                        `json:"workspace_mode"`
	OrgID               string                        `json:"org_id,omitempty"`
	ActiveTarget        string                        `json:"active_target"`
	SafetyConfirmed     bool                          `json:"safety_confirmed"`
	BreakGlass          []string                      `json:"break_glass_principals"`
	LogBackend          string                        `json:"log_backend"`
	LogSource           string                        `json:"log_source"`
	Ladder              []TargetLadderStage           `json:"ladder"`
	AvailablePacks      []*kernel.Pack                `json:"available_packs,omitempty"`
	CleanRuleCount      int                           `json:"clean_rule_count"`
	UnresolvedCount     int                           `json:"unresolved_conflict_count"`
	NextConflictCard    *simulator.DecisionCard       `json:"next_conflict_card,omitempty"`
	ActiveWaiversCount  int                           `json:"active_waivers_count"`
	ExpiringSoonWaivers []*waiver.Waiver              `json:"expiring_soon_waivers,omitempty"`
	ExpiredWaivers      []*waiver.Waiver              `json:"expired_waivers,omitempty"`
	NextPrompt          string                        `json:"next_prompt"`
	RecommendedActions  []string                      `json:"recommended_actions,omitempty"`
}

// ProgressTrailString renders the persistent 5-step progress trail shown at the top of every guided turn.
func ProgressTrailString(step int, completed bool) string {
	labels := []string{
		"1. Safety Setup",
		"2. Scope & Goal",
		"3. Simulate",
		"4. Resolve Hits",
		"5. Pre-Flight & PR",
	}
	parts := make([]string, len(labels))
	for i, lbl := range labels {
		idx := i + 1
		switch {
		case completed || idx < step:
			parts[i] = fmt.Sprintf("[✓ %s]", lbl)
		case idx == step:
			parts[i] = fmt.Sprintf("[● %s]", lbl)
		default:
			parts[i] = fmt.Sprintf("[○ %s]", lbl)
		}
	}
	return strings.Join(parts, " ──► ")
}

// LoadWaivers loads and classifies all YAML waivers in the workspace waivers_dir.
func (a *App) LoadWaivers() (*waiver.WaiverSet, error) {
	return waiver.LoadDir(a.Config.ResolvePath(a.Config.WaiversDir), a.Now())
}

func (a *App) canonicalKernelID(idOrSlug string) string {
	if k, ok := a.Catalog.GetKernel(idOrSlug); ok {
		return k.ID
	}
	return idOrSlug
}

// TargetKernels resolves the currently enabled (non-deferred) Kernels for targetID.
func (a *App) TargetKernels(targetID string) (*config.TargetConfig, []*kernel.Kernel, error) {
	tgt, err := a.Config.Target(targetID)
	if err != nil {
		return nil, nil, err
	}
	kernels, err := a.Catalog.ResolveSelection(tgt.Kernels, tgt.Packs, tgt.DeferredKernels)
	if err != nil {
		return nil, nil, err
	}
	return tgt, kernels, nil
}

// Status evaluates the current 5-step guided rollout checkpoint, conflict queue, and stage ladder.
func (a *App) Status(ctx context.Context) (*RolloutStatus, error) {
	ws, err := a.LoadWaivers()
	if err != nil {
		return nil, err
	}

	st := &RolloutStatus{
		WorkspaceMode:       a.Config.Mode,
		OrgID:               a.Config.OrgID,
		ActiveTarget:        a.Config.ActiveTarget,
		SafetyConfirmed:     a.Config.SafetyConfirmed,
		BreakGlass:          append([]string(nil), a.Config.BreakGlassPrincipals...),
		LogBackend:          a.Config.Logs.Backend,
		LogSource:           a.logSourceSummary(),
		AvailablePacks:      a.Catalog.ListPacks(),
		ActiveWaiversCount:  len(ws.Active),
		ExpiringSoonWaivers: ws.ExpiringSoon,
		ExpiredWaivers:      ws.Expired,
	}

	for _, t := range a.Config.Targets {
		selected, _ := a.Catalog.ResolveSelection(t.Kernels, t.Packs, t.DeferredKernels)
		st.Ladder = append(st.Ladder, TargetLadderStage{
			ID:             t.ID,
			Name:           t.Name,
			AWSTargetID:    t.AWSTargetID,
			Accounts:       t.Accounts,
			Packs:          t.Packs,
			SelectedCount:  len(selected),
			DeferredCount:  len(t.DeferredKernels),
			AvailableSlots: t.AvailableSlots("scp", a.Config.Budget.MaxAttachments),
			Compiled:       a.moduleCurrent(t.ID), Deployment: "UNKNOWN",
			IsActive: strings.EqualFold(t.ID, a.Config.ActiveTarget),
		})
	}

	// Checkpoint 1: Safety Setup
	if !a.Config.SafetyConfirmed || len(a.Config.BreakGlassPrincipals) == 0 || len(a.Config.Targets) == 0 {
		st.Checkpoint = CheckpointSafetySetup
		st.CheckpointNumber = 1
		st.ProgressTrail = ProgressTrailString(1, false)
		st.NextPrompt = "Confirm the target membership and actual recovery roles. Discovered names are candidates only."
		return st, nil
	}

	tgt, selectedKernels, err := a.TargetKernels(a.Config.ActiveTarget)
	if err != nil {
		return nil, err
	}

	// Checkpoint 2: Canary Scope & Goal-Based Starter Packs
	if len(selectedKernels) == 0 {
		st.Checkpoint = CheckpointScopeAndGoal
		st.CheckpointNumber = 2
		st.ProgressTrail = ProgressTrailString(2, false)
		st.NextPrompt = fmt.Sprintf("Pick a goal-based starter pack for %s (%s). Recommended first PR: day-1-quick-wins.", tgt.Name, tgt.AWSTargetID)
		return st, nil
	}

	// Checkpoints 3 & 4: Simulate & Resolve Conflicts one card at a time
	if a.Sim == nil {
		st.Checkpoint = CheckpointSimulate
		st.CheckpointNumber = 3
		st.ProgressTrail = ProgressTrailString(3, false)
		st.NextPrompt = "Check the CloudTrail home region or use popcorn_logs to select a source. No simulation has run."
		return st, nil
	}

	simRep, err := a.SimulateTarget(ctx, tgt.ID, nil, "")
	if err != nil {
		return nil, err
	}

	st.Coverage = &simRep.Coverage
	var unresolved []simulator.DecisionCard
	for _, card := range simRep.ConflictCards {
		if tgt.Reviews[card.KernelID] == a.reviewKey(tgt, card, simRep.Coverage) {
			continue
		}
		if card.Verdict == simulator.VerdictInsufficientCoverage {
			st.CoverageReview = append(st.CoverageReview, card.KernelID)
		}
		unresolved = append(unresolved, card)
	}
	for i := range unresolved {
		unresolved[i].CardIndex = i + 1
		unresolved[i].TotalCards = len(unresolved)
	}

	st.CleanRuleCount = len(simRep.CleanBatch)
	st.UnresolvedCount = len(unresolved)

	if len(unresolved) > 0 {
		st.Checkpoint = CheckpointResolveHits
		st.CheckpointNumber = 4
		st.ProgressTrail = ProgressTrailString(4, false)
		nextCard := unresolved[0]
		st.NextConflictCard = &nextCard
		st.NextPrompt = fmt.Sprintf("Review %s. %s", nextCard.KernelID, nextCard.Summary)
		if nextCard.Verdict == simulator.VerdictInsufficientCoverage {
			st.NextPrompt = fmt.Sprintf("%d rule(s) share an evidence gap. Explain it once. Obtain delivery evidence, defer, or explicitly acknowledge only the requested rules for a proposal.", len(st.CoverageReview))
		}
		return st, nil
	}

	// File equality says nothing about deployment.
	if a.moduleCurrent(tgt.ID) {
		st.Checkpoint = CheckpointRolloutLadder
		st.CheckpointNumber = 5
		st.ProgressTrail = ProgressTrailString(5, true)
		st.RecommendedActions = a.buildLadderActions(tgt, ws)
		st.NextPrompt = fmt.Sprintf("Welcome back! %s has %d compiled guardrails ready. Choose your next rollout step.", tgt.Name, len(selectedKernels))
		return st, nil
	}

	// Checkpoint 5: Pre-Flight Safety Receipt & PR Generation
	st.Checkpoint = CheckpointPreflightPR
	st.CheckpointNumber = 5
	st.ProgressTrail = ProgressTrailString(5, false)
	st.NextPrompt = fmt.Sprintf("Review %d proposed guardrails for %s and prepare a change in the infrastructure repository. AWS deployment is unverified.", len(selectedKernels), tgt.Name)
	if !simRep.Coverage.Verified {
		st.NextPrompt += " Coverage is still incomplete. Include that limitation in the review."
	}
	return st, nil
}

func (a *App) buildLadderActions(active *config.TargetConfig, ws *waiver.WaiverSet) []string {
	var actions []string
	for _, other := range a.Config.Targets {
		if !strings.EqualFold(other.ID, active.ID) && !a.moduleCurrent(other.ID) {
			actions = append(actions, fmt.Sprintf("Review %s pack (%s) to %s (%s)", active.Name, strings.Join(active.Packs, ", "), other.Name, other.AWSTargetID))
			break
		}
	}
	actions = append(actions, fmt.Sprintf("Layer on the next goal pack on %s (e.g., stop-public-exposure, region-and-compute, or aws-top-25)", active.Name))
	if len(ws.ExpiringSoon) > 0 || len(ws.Expired) > 0 {
		actions = append(actions, fmt.Sprintf("Review waivers (%d expiring soon, %d expired)", len(ws.ExpiringSoon), len(ws.Expired)))
	}
	return actions
}

func (a *App) moduleCurrent(id string) bool {
	_, alertErr := os.Stat(filepath.Join(a.Config.ResolvePath(a.Config.OutputDir), "alerting.tf"))
	receipt, _, files, err := a.PreviewReceipt(id, "", alertErr == nil)
	if err != nil {
		return false
	}
	diff, err := terraform.CheckModule(receipt.OutputDir, files)
	return err == nil && len(diff) == 0
}

func (a *App) logSourceSummary() string {
	if strings.EqualFold(a.Config.Logs.Backend, "athena") {
		return fmt.Sprintf("athena://%s.%s -> %s", a.Config.Logs.Athena.Database, a.Config.Logs.Athena.Table, a.Config.Logs.Athena.OutputS3URI)
	}
	return a.Config.Logs.EventsPath
}

type ConfigureUpdate struct {
	SafetyConfirmed      *bool
	BreakGlassPrincipals []string
	ActiveTarget         string
	Packs                []string
	Kernels              []string
	PromoteFromTarget    string
	Parameters           map[string]any
}

// Configure updates workspace safety setup, target selection, packs/kernels, or parameters and persists popcorn.yaml.
func (a *App) Configure(upd ConfigureUpdate) error {
	if len(upd.BreakGlassPrincipals) > 0 {
		for _, bg := range upd.BreakGlassPrincipals {
			if strings.TrimSpace(bg) == "" || strings.TrimSpace(bg) == "*" {
				return fmt.Errorf("invalid break_glass_principal %q", bg)
			}
		}
		a.Config.BreakGlassPrincipals = upd.BreakGlassPrincipals
		a.Config.SafetyConfirmed = false
	}
	if upd.SafetyConfirmed != nil {
		a.Config.SafetyConfirmed = *upd.SafetyConfirmed
	}
	if upd.ActiveTarget != "" {
		tgt, err := a.Config.Target(upd.ActiveTarget)
		if err != nil {
			return err
		}
		if a.Config.ActiveTarget != tgt.ID && upd.SafetyConfirmed == nil {
			a.Config.SafetyConfirmed = false
		}
		a.Config.ActiveTarget = tgt.ID
	}
	if len(upd.Parameters) > 0 {
		if a.Config.Parameters == nil {
			a.Config.Parameters = map[string]any{}
		}
		for k, v := range upd.Parameters {
			a.Config.Parameters[k] = v
		}
	}

	if upd.PromoteFromTarget != "" {
		src, err := a.Config.Target(upd.PromoteFromTarget)
		if err != nil {
			return err
		}
		dst, err := a.Config.Target(a.Config.ActiveTarget)
		if err != nil {
			return err
		}
		dst.Packs = append([]string(nil), src.Packs...)
		dst.Kernels = append([]string(nil), src.Kernels...)
		dst.DeferredKernels = nil
		dst.Reviews = nil
	}

	if len(upd.Packs) > 0 || len(upd.Kernels) > 0 {
		tgt, err := a.Config.Target(a.Config.ActiveTarget)
		if err != nil {
			return err
		}
		for _, p := range upd.Packs {
			if _, ok := a.Catalog.GetPack(p); !ok {
				return fmt.Errorf("unknown pack %q", p)
			}
		}
		for _, kid := range upd.Kernels {
			if _, ok := a.Catalog.GetKernel(kid); !ok {
				return fmt.Errorf("unknown kernel %q", kid)
			}
		}
		if len(upd.Packs) > 0 {
			tgt.Packs = upd.Packs
		}
		if len(upd.Kernels) > 0 {
			var canonical []string
			for _, kid := range upd.Kernels {
				k, _ := a.Catalog.GetKernel(kid)
				canonical = append(canonical, k.ID)
			}
			tgt.Kernels = canonical
		}
	}

	return a.Config.Save("")
}

// Bind approval to a specific finding. Never carry a coverage-gap decision
// forward to a newly observed impact, a different caller sample or a new scope.
func (a *App) reviewKey(tgt *config.TargetConfig, card simulator.DecisionCard, cov simulator.CoverageProvenance) string {
	card.CardIndex, card.TotalCards = 0, 0
	data, _ := json.Marshal([]any{tgt.AWSTargetID, tgt.Accounts, a.Config.Logs, a.Config.BreakGlassPrincipals, a.Config.EffectiveParameters(tgt.ID), cov.Verified, cov.Warnings, card})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// ResolveConflict records a user's Checkpoint 4 decision ("accept" / "fix_or_accept" or "defer") for a Kernel on the active target.
func (a *App) ResolveConflict(targetID, kernelID, action string) error {
	return a.ResolveConflictContext(context.Background(), targetID, kernelID, action)
}

func (a *App) ResolveConflictContext(ctx context.Context, targetID, kernelID, action string) error {
	tgt, err := a.Config.Target(targetID)
	if err != nil {
		return err
	}
	k, ok := a.Catalog.GetKernel(kernelID)
	if !ok {
		return fmt.Errorf("unknown kernel %q", kernelID)
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "defer", "skip":
		tgt.DeferredKernels = appendUnique(tgt.DeferredKernels, k.ID)
	case "accept", "fix_or_accept", "review_confirmed":
		report, err := a.SimulateTarget(ctx, tgt.ID, nil, "")
		if err != nil {
			return err
		}
		for _, card := range report.ConflictCards {
			if card.KernelID == k.ID {
				if tgt.Reviews == nil {
					tgt.Reviews = map[string]string{}
				}
				tgt.Reviews[k.ID] = a.reviewKey(tgt, card, report.Coverage)
				return a.Config.Save("")
			}
		}
		return fmt.Errorf("no current finding for %s in the selected rules", k.ID)
	default:
		return fmt.Errorf("unsupported conflict resolution action %q (expected accept, defer, or draft waiver)", action)
	}
	return a.Config.Save("")
}

// AcknowledgeCoverage permits one user decision for rules sharing the same
// missing evidence. Validate the whole set before saving any acknowledgement.
func (a *App) AcknowledgeCoverage(ctx context.Context, ids []string) error {
	tgt, err := a.Config.Target("")
	if err != nil {
		return err
	}
	report, err := a.SimulateTarget(ctx, tgt.ID, nil, "")
	if err != nil {
		return err
	}
	gaps := map[string]string{}
	for _, card := range report.ConflictCards {
		if card.Verdict == simulator.VerdictInsufficientCoverage {
			gaps[card.KernelID] = a.reviewKey(tgt, card, report.Coverage)
		}
	}
	for _, id := range ids {
		if gaps[id] == "" {
			return fmt.Errorf("%s is not a selected rule with an unresolved coverage gap. Recheck popcorn_status", id)
		}
	}
	if tgt.Reviews == nil {
		tgt.Reviews = map[string]string{}
	}
	for _, id := range ids {
		tgt.Reviews[id] = gaps[id]
	}
	return a.Config.Save("")
}

// DraftWaiver writes a Git-tracked YAML waiver for kernelID and optionally marks Partial/Static review confirmed.
func (a *App) DraftWaiver(in waiver.DraftInput, markReviewed bool) (*waiver.Waiver, string, error) {
	k, ok := a.Catalog.GetKernel(in.KernelID)
	if !ok {
		return nil, "", fmt.Errorf("unknown kernel %q", in.KernelID)
	}
	in.KernelID = k.ID
	if in.Now.IsZero() {
		in.Now = a.Now()
	}
	if len(in.Targets) == 0 && a.Config.ActiveTarget != "" {
		in.Targets = []string{a.Config.ActiveTarget}
	}
	w, path, err := waiver.WriteDraft(a.Config.ResolvePath(a.Config.WaiversDir), in)
	if err != nil {
		return nil, "", err
	}
	if markReviewed && a.Config.ActiveTarget != "" && k.Confidence != kernel.ConfidenceExact {
		// An exception must never silently accept a remaining positive match.
		st, err := a.Status(context.Background())
		if err != nil {
			return w, path, err
		}
		if c := st.NextConflictCard; c != nil && c.KernelID == k.ID && c.UnwaivedHits == 0 {
			t, _ := a.Config.Target(a.Config.ActiveTarget)
			if t.Reviews == nil {
				t.Reviews = map[string]string{}
			}
			t.Reviews[k.ID] = a.reviewKey(t, *c, *st.Coverage)
			if err := a.Config.Save(""); err != nil {
				return w, path, err
			}
		}
	}
	return w, path, nil
}

// SimulateTarget executes a single-pass CloudTrail simulation for explicit kernels, a pack, or the target's configured selection.
func (a *App) SimulateTarget(ctx context.Context, targetID string, explicitKernels []string, packID string) (*simulator.SimulationReport, error) {
	if a.Sim == nil {
		return nil, errors.New("simulation backend is not configured (set Athena table/output_s3_uri or DuckDB events_path in popcorn.yaml)")
	}
	tgt, err := a.Config.Target(targetID)
	if err != nil {
		return nil, err
	}

	var kernels []*kernel.Kernel
	if len(explicitKernels) > 0 || packID != "" {
		var packs []string
		if packID != "" {
			packs = []string{packID}
		}
		kernels, err = a.Catalog.ResolveSelection(explicitKernels, packs, nil)
	} else {
		kernels, err = a.Catalog.ResolveSelection(tgt.Kernels, tgt.Packs, tgt.DeferredKernels)
	}
	if err != nil {
		return nil, err
	}
	if len(kernels) == 0 {
		return nil, errors.New("no kernels selected for dry-run")
	}

	ws, err := a.LoadWaivers()
	if err != nil {
		return nil, err
	}
	filters := ws.ActiveFiltersForTarget(tgt.ID, tgt.AWSTargetID, tgt.Accounts, a.canonicalKernelID)

	if len(tgt.Accounts) == 0 {
		return nil, errors.New("selected target has no discovered accounts; refusing an unscoped scan")
	}
	end, err := a.scanEnd()
	if err != nil {
		return nil, err
	}
	var evidence *simulator.CoverageEvidence
	if f := a.Config.Logs.CoverageFile; f != "" {
		data, err := os.ReadFile(a.Config.ResolvePath(f))
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal(data, &evidence); err != nil {
			return nil, fmt.Errorf("invalid delivery evidence: %w", err)
		}
	}
	return a.Sim.Simulate(ctx, simulator.SimulateRequest{
		End: end, ManagementAccount: a.Config.ManagementAccount, Evidence: evidence,
		Synthetic:      a.Config.Mode == "demo" && a.Config.Logs.Backend == "duckdb" && !strings.HasPrefix(a.Config.Logs.EventsPath, "s3://"),
		Kernels:        kernels,
		Parameters:     a.Config.EffectiveParameters(tgt.ID),
		Accounts:       tgt.Accounts,
		WindowDays:     a.Config.Logs.WindowDays,
		ActiveWaivers:  filters,
		IncludeSamples: true,
		SampleLimit:    5,
	})
}

func (a *App) scanEnd() (time.Time, error) {
	now := a.Now().UTC()
	if v := a.Config.Logs.AsOf; !v.IsZero() {
		if v.After(now) {
			return time.Time{}, errors.New("as_of cannot be in the future")
		}
		return v, nil
	}
	return now, nil
}

// InspectKernelHits runs drill-down inspection for matched CloudTrail calls of a single Kernel.
func (a *App) InspectKernelHits(ctx context.Context, targetID, kernelID string, limit int) ([]simulator.HitEvent, error) {
	return a.Inspect(ctx, targetID, kernelID, limit, false)
}
func (a *App) Inspect(ctx context.Context, targetID, kernelID string, limit int, includeExempt bool) ([]simulator.HitEvent, error) {
	if a.Sim == nil {
		return nil, errors.New("simulation backend is not configured")
	}
	k, ok := a.Catalog.GetKernel(kernelID)
	if !ok {
		return nil, fmt.Errorf("unknown kernel %q", kernelID)
	}
	tgt, err := a.Config.Target(targetID)
	if err != nil {
		return nil, err
	}
	ws, err := a.LoadWaivers()
	if err != nil {
		return nil, err
	}
	filters := ws.ActiveFiltersForTarget(tgt.ID, tgt.AWSTargetID, tgt.Accounts, a.canonicalKernelID)
	if len(tgt.Accounts) == 0 {
		return nil, errors.New("selected target has no discovered accounts; refusing an unscoped inspection")
	}
	end, err := a.scanEnd()
	if err != nil {
		return nil, err
	}
	return a.Sim.Inspect(ctx, simulator.InspectRequest{
		End: end, ManagementAccount: a.Config.ManagementAccount, IncludeExempt: includeExempt,
		Kernel:        k,
		Parameters:    a.Config.EffectiveParameters(tgt.ID),
		Accounts:      tgt.Accounts,
		WindowDays:    a.Config.Logs.WindowDays,
		ActiveWaivers: filters,
		Limit:         limit,
	})
}

type SafetyReceipt struct {
	TargetID             string                          `json:"target_id"`
	TargetName           string                          `json:"target_name"`
	AWSTargetID          string                          `json:"aws_target_id"`
	Accounts             []string                        `json:"accounts"`
	BreakGlassPrincipals []string                        `json:"break_glass_principals"`
	BreakGlassVerified   bool                            `json:"break_glass_verified"`
	EnabledKernels       []string                        `json:"enabled_kernels"`
	DeferredKernels      []string                        `json:"deferred_kernels,omitempty"`
	ActiveWaivers        []compiler.AppliedWaiverSummary `json:"active_waivers,omitempty"`
	PrunedExpiredWaivers []string                        `json:"pruned_expired_waivers,omitempty"`
	SCPSlotsUsed         int                             `json:"scp_slots_used"`
	SCPSlotsAvailable    int                             `json:"scp_slots_available"`
	RCPSlotsUsed         int                             `json:"rcp_slots_used"`
	RCPSlotsAvailable    int                             `json:"rcp_slots_available"`
	Policies             []compiler.PackedPolicy         `json:"policies"`
	PlannedFiles         []string                        `json:"planned_files"`
	OutputDir            string                          `json:"output_dir"`
}

// FormatReceipt renders a human-readable Pre-Flight Safety Receipt for Checkpoint 5.
func (r *SafetyReceipt) FormatText() string {
	var b strings.Builder
	b.WriteString("┌──────────────────────────────────────────────────────────────────┐\n")
	b.WriteString("│                 POPCORN PRE-FLIGHT SAFETY RECEIPT                │\n")
	b.WriteString("└──────────────────────────────────────────────────────────────────┘\n")
	b.WriteString(fmt.Sprintf("  Target Stage:       %s (%s)\n", r.TargetName, r.AWSTargetID))
	if len(r.Accounts) > 0 {
		b.WriteString(fmt.Sprintf("  Member Accounts:    %s\n", strings.Join(r.Accounts, ", ")))
	}
	b.WriteString(fmt.Sprintf("  Recovery policy checks passed (%d configured principal pattern(s), access untested)\n", len(r.BreakGlassPrincipals)))
	for _, bg := range r.BreakGlassPrincipals {
		b.WriteString(fmt.Sprintf("                        - %s\n", bg))
	}
	b.WriteString(fmt.Sprintf("  Guardrails Proposed: %d Kernel(s)\n", len(r.EnabledKernels)))
	for _, kid := range r.EnabledKernels {
		b.WriteString(fmt.Sprintf("                        - %s\n", kid))
	}
	if len(r.DeferredKernels) > 0 {
		b.WriteString(fmt.Sprintf("  Deferred (Skipped): %d (%s)\n", len(r.DeferredKernels), strings.Join(r.DeferredKernels, ", ")))
	}
	if len(r.ActiveWaivers) == 0 {
		b.WriteString("  Temporary Waivers:  None\n")
	} else {
		b.WriteString(fmt.Sprintf("  Temporary Waivers:  %d active\n", len(r.ActiveWaivers)))
		for _, w := range r.ActiveWaivers {
			b.WriteString(fmt.Sprintf("                        - %s (%s) -> expires %s [%s]\n", w.ID, w.KernelID, w.ExpiresAt, w.Ticket))
		}
	}
	if r.SCPSlotsUsed > 0 {
		b.WriteString(fmt.Sprintf("  SCP Slot Budget:    %d of %d available slot(s)\n", r.SCPSlotsUsed, r.SCPSlotsAvailable))
	}
	if r.RCPSlotsUsed > 0 {
		b.WriteString(fmt.Sprintf("  RCP Slot Budget:    %d of %d available slot(s)\n", r.RCPSlotsUsed, r.RCPSlotsAvailable))
	}
	for _, p := range r.Policies {
		b.WriteString(fmt.Sprintf("  Policy Payload:     %s · %d / %d payload bytes (%d AWS limit, %dB headroom left)\n",
			p.Name, p.ByteLength, p.MaxPayloadBytes, p.MaxAWSBytes, p.HeadroomLeft))
	}
	b.WriteString(fmt.Sprintf("  Terraform Output:   %s/ (%s)\n", r.OutputDir, strings.Join(r.PlannedFiles, ", ")))
	return b.String()
}

type CompileRequest struct {
	TargetID     string
	OutputDir    string
	WithAlerting bool
	DryRun       bool
	CheckOnly    bool
}

// PreviewReceipt compiles the target's guardrails in memory and builds the Checkpoint 5 Pre-Flight Safety Receipt.
func (a *App) PreviewReceipt(targetID string, outDir string, withAlerting bool) (*SafetyReceipt, *compiler.CompileOutput, map[string][]byte, error) {
	tgt, kernels, err := a.TargetKernels(targetID)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(kernels) == 0 {
		return nil, nil, nil, fmt.Errorf("target %q has no selected kernels or packs", tgt.ID)
	}
	ws, err := a.LoadWaivers()
	if err != nil {
		return nil, nil, nil, err
	}

	compiled, err := compiler.Compile(compiler.CompileInput{
		Target:               *tgt,
		Kernels:              kernels,
		Parameters:           a.Config.EffectiveParameters(tgt.ID),
		ActiveWaivers:        ws,
		BreakGlassPrincipals: a.Config.BreakGlassPrincipals,
		Budget:               a.Config.Budget,
	})
	if err != nil {
		return nil, nil, nil, err
	}

	effectiveAlerting := withAlerting || a.Config.Alerting.Enabled
	files, err := terraform.RenderModule(compiled, terraform.RenderOptions{
		WithAlerting: effectiveAlerting,
		SNSTopicARN:  a.Config.Alerting.SNSTopic,
	})
	if err != nil {
		return nil, nil, nil, err
	}

	var planned []string
	for rel := range files {
		planned = append(planned, rel)
	}
	sort.Strings(planned)

	var enabledIDs []string
	for _, k := range kernels {
		enabledIDs = append(enabledIDs, k.ID)
	}

	resolvedOut := outDir
	if resolvedOut == "" {
		resolvedOut = a.Config.ResolvePath(a.Config.OutputDir)
	}

	receipt := &SafetyReceipt{
		TargetID:             tgt.ID,
		TargetName:           tgt.Name,
		AWSTargetID:          tgt.AWSTargetID,
		Accounts:             tgt.Accounts,
		BreakGlassPrincipals: compiled.BreakGlassPrincipals,
		BreakGlassVerified:   compiled.BreakGlassVerified,
		EnabledKernels:       enabledIDs,
		DeferredKernels:      tgt.DeferredKernels,
		ActiveWaivers:        compiled.AppliedWaivers,
		PrunedExpiredWaivers: compiled.PrunedExpiredWaivers,
		SCPSlotsUsed:         compiled.SCPSlotsUsed,
		SCPSlotsAvailable:    compiled.SCPSlotsAvailable,
		RCPSlotsUsed:         compiled.RCPSlotsUsed,
		RCPSlotsAvailable:    compiled.RCPSlotsAvailable,
		Policies:             compiled.Policies,
		PlannedFiles:         planned,
		OutputDir:            resolvedOut,
	}
	return receipt, compiled, files, nil
}

// Compile executes compilation, optionally checks CI drift (--check), or writes Terraform files to disk.
func (a *App) Compile(req CompileRequest) (*SafetyReceipt, []string, error) {
	receipt, _, files, err := a.PreviewReceipt(req.TargetID, req.OutputDir, req.WithAlerting)
	if err != nil {
		return nil, nil, err
	}
	if req.DryRun {
		return receipt, nil, nil
	}
	if req.CheckOnly {
		diffs, err := terraform.CheckModule(receipt.OutputDir, files)
		if err != nil {
			return receipt, nil, err
		}
		if len(diffs) > 0 {
			return receipt, diffs, fmt.Errorf("compiled Terraform module in %s is out of sync (%d difference(s)): %s",
				receipt.OutputDir, len(diffs), strings.Join(diffs, "; "))
		}
		return receipt, nil, nil
	}

	if !a.Config.SafetyConfirmed {
		return nil, nil, errors.New("confirm the target and recovery principals before writing Terraform")
	}
	written, err := terraform.WriteModule(receipt.OutputDir, files)
	if err != nil {
		return nil, nil, err
	}
	return receipt, written, nil
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if strings.EqualFold(existing, item) {
			return list
		}
	}
	return append(list, item)
}
