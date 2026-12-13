package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultMaxPolicyBytes = 5120
	DefaultHeadroomBytes  = 200
	DefaultMaxAttachments = 5
	DefaultWindowDays     = 30
	DefaultWaiversDir     = "waivers"
	DefaultOutputDir      = "popcorn_guardrails"
)

// Config represents the stateful workspace configuration stored in popcorn.yaml.
// It persists rollout progress across the 5-checkpoint guided flow, CLI, CI, and MCP sessions.
type Config struct {
	ManagementAccount    string         `yaml:"management_account_id,omitempty" json:"management_account_id,omitempty"`
	SchemaVersion        int            `yaml:"schema_version" json:"schema_version"`
	WorkspaceName        string         `yaml:"workspace_name,omitempty" json:"workspace_name,omitempty"`
	OrgID                string         `yaml:"org_id,omitempty" json:"org_id,omitempty"`
	Mode                 string         `yaml:"mode,omitempty" json:"mode,omitempty"` // "demo" or "aws"
	SafetyConfirmed      bool           `yaml:"safety_confirmed" json:"safety_confirmed"`
	ActiveTarget         string         `yaml:"active_target,omitempty" json:"active_target,omitempty"`
	BreakGlassPrincipals []string       `yaml:"break_glass_principals,omitempty" json:"break_glass_principals,omitempty"`
	Parameters           map[string]any `yaml:"parameters,omitempty" json:"parameters,omitempty"`
	Logs                 LogConfig      `yaml:"logs" json:"logs"`
	Budget               BudgetConfig   `yaml:"budget" json:"budget"`
	Kernels              KernelSource   `yaml:"kernels,omitempty" json:"kernels,omitempty"`
	WaiversDir           string         `yaml:"waivers_dir,omitempty" json:"waivers_dir,omitempty"`
	OutputDir            string         `yaml:"output_dir,omitempty" json:"output_dir,omitempty"`
	Alerting             AlertingConfig `yaml:"alerting,omitempty" json:"alerting,omitempty"`
	Targets              []TargetConfig `yaml:"targets,omitempty" json:"targets,omitempty"`
	ConfigPath           string         `yaml:"-" json:"-"`
}

type KernelSource struct {
	Source string `yaml:"source,omitempty" json:"source,omitempty"` // "embedded" (default) or filesystem path
}

type LogConfig struct {
	AsOf         time.Time    `yaml:"as_of,omitempty" json:"as_of,omitzero"`
	CoverageFile string       `yaml:"coverage_file,omitempty" json:"coverage_file,omitempty"`
	Backend      string       `yaml:"backend" json:"backend"` // "duckdb" or "athena"
	EventsPath   string       `yaml:"events_path,omitempty" json:"events_path,omitempty"`
	WindowDays   int          `yaml:"window_days,omitempty" json:"window_days,omitempty"`
	AWSProfile   string       `yaml:"aws_profile,omitempty" json:"aws_profile,omitempty"`
	AWSRegion    string       `yaml:"aws_region,omitempty" json:"aws_region,omitempty"`
	Athena       AthenaConfig `yaml:"athena,omitempty" json:"athena,omitempty"`
}

type AthenaConfig struct {
	Database    string `yaml:"database,omitempty" json:"database,omitempty"`
	Table       string `yaml:"table,omitempty" json:"table,omitempty"`
	WorkGroup   string `yaml:"workgroup,omitempty" json:"workgroup,omitempty"`
	OutputS3URI string `yaml:"output_s3_uri,omitempty" json:"output_s3_uri,omitempty"`
}

type BudgetConfig struct {
	MaxPolicyBytes int `yaml:"max_policy_bytes" json:"max_policy_bytes"`
	HeadroomBytes  int `yaml:"headroom_bytes" json:"headroom_bytes"`
	MaxAttachments int `yaml:"max_attachments" json:"max_attachments"`
}

func (b BudgetConfig) EffectivePayloadBytes() int {
	maxBytes := b.MaxPolicyBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPolicyBytes
	}
	headroom := b.HeadroomBytes
	if headroom < 0 {
		headroom = 0
	}
	eff := maxBytes - headroom
	if eff <= 0 {
		return maxBytes
	}
	return eff
}

type AlertingConfig struct {
	Enabled  bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	SNSTopic string `yaml:"sns_topic_arn,omitempty" json:"sns_topic_arn,omitempty"`
}

type TargetConfig struct {
	ID                     string            `yaml:"id" json:"id"`
	Name                   string            `yaml:"name" json:"name"`
	AWSTargetID            string            `yaml:"aws_target_id" json:"aws_target_id"`       // e.g. ou-xxxx-xxxxxxxx, r-xxxx, or 12-digit account ID
	TargetType             string            `yaml:"target_type,omitempty" json:"target_type"` // ORGANIZATIONAL_UNIT, ACCOUNT, ROOT
	Accounts               []string          `yaml:"accounts,omitempty" json:"accounts,omitempty"`
	ExistingSCPAttachments int               `yaml:"existing_scp_attachments" json:"existing_scp_attachments"`
	ExistingRCPAttachments int               `yaml:"existing_rcp_attachments" json:"existing_rcp_attachments"`
	Packs                  []string          `yaml:"packs,omitempty" json:"packs,omitempty"`
	Kernels                []string          `yaml:"kernels,omitempty" json:"kernels,omitempty"`
	DeferredKernels        []string          `yaml:"deferred_kernels,omitempty" json:"deferred_kernels,omitempty"`
	Reviews                map[string]string `yaml:"reviews,omitempty" json:"reviews,omitempty"`
	ReviewedKernels        []string          `yaml:"reviewed_kernels,omitempty" json:"reviewed_kernels,omitempty"`
	Parameters             map[string]any    `yaml:"parameters,omitempty" json:"parameters,omitempty"`
	LegacyDeployed         bool              `yaml:"deployed,omitempty" json:"-"` // Pre-0.2 meant files were written, never proof of attachment.
}

// AvailableSlots returns how many policy attachment slots remain for a target ("scp" or "rcp").
func (t TargetConfig) AvailableSlots(policyTarget string, maxAttachments int) int {
	if maxAttachments <= 0 {
		maxAttachments = DefaultMaxAttachments
	}
	existing := t.ExistingSCPAttachments
	if strings.EqualFold(policyTarget, "rcp") {
		existing = t.ExistingRCPAttachments
	}
	avail := maxAttachments - existing
	if avail < 0 {
		return 0
	}
	return avail
}

// DefaultDemoConfig constructs a clean zero-credential demo workspace configuration.
func DefaultDemoConfig(eventsRelPath string) *Config {
	if eventsRelPath == "" {
		eventsRelPath = "demo/cloudtrail_events.json"
	}
	return &Config{
		SchemaVersion:   1,
		WorkspaceName:   "popcorn-demo",
		OrgID:           "o-demo123456",
		Mode:            "demo",
		SafetyConfirmed: false,
		ActiveTarget:    "sandbox",
		BreakGlassPrincipals: []string{
			"arn:aws:iam::*:role/AWSReservedSSO_AWSAdministratorAccess_*",
			"arn:aws:iam::*:role/OrganizationAccountAccessRole",
		},
		Parameters: map[string]any{
			"allowed_regions": []string{"us-east-1", "us-west-2"},
			"org_id":          "o-demo123456",
		},
		Logs: LogConfig{
			Backend:    "duckdb",
			EventsPath: eventsRelPath,
			WindowDays: DefaultWindowDays,
			AWSRegion:  "us-east-1",
		},
		Budget: BudgetConfig{
			MaxPolicyBytes: DefaultMaxPolicyBytes,
			HeadroomBytes:  DefaultHeadroomBytes,
			MaxAttachments: DefaultMaxAttachments,
		},
		Kernels: KernelSource{
			Source: "embedded",
		},
		WaiversDir: DefaultWaiversDir,
		OutputDir:  DefaultOutputDir,
		Targets: []TargetConfig{
			{
				ID:                     "sandbox",
				Name:                   "Sandbox OU",
				AWSTargetID:            "ou-demo-sandbox1",
				TargetType:             "ORGANIZATIONAL_UNIT",
				Accounts:               []string{"111122223333"},
				ExistingSCPAttachments: 1, // AWS default FullAWSAccess
				ExistingRCPAttachments: 1, // AWS default RCPFullAWSAccess
			},
			{
				ID:                     "production",
				Name:                   "Production OU",
				AWSTargetID:            "ou-demo-prod0001",
				TargetType:             "ORGANIZATIONAL_UNIT",
				Accounts:               []string{"444455556666", "777788889999"},
				ExistingSCPAttachments: 1,
				ExistingRCPAttachments: 1,
			},
		},
	}
}

// DefaultAWSConfig constructs an initial live-AWS workspace configuration ready for discovery.
func DefaultAWSConfig(profile, region string) *Config {
	if region == "" {
		region = "us-east-1"
	}
	return &Config{
		SchemaVersion:   1,
		WorkspaceName:   "aws-organization",
		Mode:            "aws",
		SafetyConfirmed: false,
		ActiveTarget:    "sandbox",
		// A trail's home region does not define an organization's approved regions.
		Parameters: map[string]any{},
		Logs: LogConfig{
			Backend:    "duckdb",
			WindowDays: DefaultWindowDays,
			AWSProfile: profile,
			AWSRegion:  region,
		},
		Budget: BudgetConfig{
			MaxPolicyBytes: DefaultMaxPolicyBytes,
			HeadroomBytes:  DefaultHeadroomBytes,
			MaxAttachments: DefaultMaxAttachments,
		},
		Kernels: KernelSource{
			Source: "embedded",
		},
		WaiversDir: DefaultWaiversDir,
		OutputDir:  DefaultOutputDir,
	}
}

// Load reads and normalizes a popcorn.yaml file.
func Load(path string) (*Config, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve config path: %w", err)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	cfg.ConfigPath = absPath
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save writes the configuration deterministically to path (or cfg.ConfigPath if path is empty).
func (c *Config) Save(path string) error {
	targetPath := path
	if targetPath == "" {
		targetPath = c.ConfigPath
	}
	if targetPath == "" {
		return errors.New("config path is empty")
	}
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return err
	}
	c.ApplyDefaults()
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return err
	}
	out, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := os.WriteFile(absPath, out, 0o644); err != nil {
		return err
	}
	c.ConfigPath = absPath
	return nil
}

// BaseDir returns the workspace directory containing popcorn.yaml.
func (c *Config) BaseDir() string {
	if c.ConfigPath == "" {
		wd, _ := os.Getwd()
		return wd
	}
	return filepath.Dir(c.ConfigPath)
}

// ResolvePath resolves a path relative to popcorn.yaml's directory unless already absolute or an s3:// URI.
func (c *Config) ResolvePath(p string) string {
	if p == "" || strings.HasPrefix(p, "s3://") || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.BaseDir(), p)
}

func (c *Config) ApplyDefaults() {
	for i := range c.Targets {
		c.Targets[i].LegacyDeployed = false
		// Old approvals had no binding to the finding they reviewed.
		c.Targets[i].ReviewedKernels = nil
	}
	if c.Logs.Backend == "athena" && c.Logs.Athena == (AthenaConfig{}) && strings.HasPrefix(c.Logs.EventsPath, "s3://") {
		c.Logs.Backend = "duckdb"
	}
	if prefix, ok := strings.CutSuffix(c.Logs.EventsPath, "/**"); ok && strings.HasPrefix(prefix, "s3://") &&
		(strings.HasSuffix(prefix, "/AWSLogs") || (c.OrgID != "" && strings.HasSuffix(prefix, "/AWSLogs/"+c.OrgID))) {
		c.Logs.EventsPath = prefix + "/{account}/CloudTrail/*/*/*/*/*.json.gz"
	}
	if c.SchemaVersion == 0 {
		c.SchemaVersion = 1
	}
	c.Logs.Backend = strings.ToLower(c.Logs.Backend)
	if c.Logs.Backend == "" {
		c.Logs.Backend = "duckdb"
	}
	if c.Logs.WindowDays == 0 {
		c.Logs.WindowDays = DefaultWindowDays
	}
	if c.Budget.MaxPolicyBytes <= 0 {
		c.Budget.MaxPolicyBytes = DefaultMaxPolicyBytes
	}
	if c.Budget.HeadroomBytes == 0 && c.Budget.MaxPolicyBytes == DefaultMaxPolicyBytes {
		c.Budget.HeadroomBytes = DefaultHeadroomBytes
	}
	if c.Budget.MaxAttachments <= 0 {
		c.Budget.MaxAttachments = DefaultMaxAttachments
	}
	if c.WaiversDir == "" {
		c.WaiversDir = DefaultWaiversDir
	}
	if c.OutputDir == "" {
		c.OutputDir = DefaultOutputDir
	}
	if c.Kernels.Source == "" {
		c.Kernels.Source = "embedded"
	}
	if c.Parameters == nil {
		c.Parameters = map[string]any{}
	}
	if c.OrgID != "" {
		if _, ok := c.Parameters["org_id"]; !ok {
			c.Parameters["org_id"] = c.OrgID
		}
	}
	if c.ActiveTarget == "" && len(c.Targets) > 0 {
		c.ActiveTarget = c.Targets[0].ID
	}
}

func (c *Config) Validate() error {
	if c.Logs.WindowDays < 0 || c.Logs.WindowDays > 3650 {
		return errors.New("window_days must be between 1 and 3650")
	}
	backend := strings.ToLower(c.Logs.Backend)
	if backend != "duckdb" && backend != "athena" {
		return fmt.Errorf("invalid logs.backend %q: must be duckdb or athena", c.Logs.Backend)
	}
	if c.Budget.HeadroomBytes < 0 || c.Budget.HeadroomBytes >= c.Budget.MaxPolicyBytes {
		return fmt.Errorf("invalid budget headroom_bytes (%d) for max_policy_bytes (%d)", c.Budget.HeadroomBytes, c.Budget.MaxPolicyBytes)
	}
	seenTargets := map[string]bool{}
	for _, t := range c.Targets {
		if strings.TrimSpace(t.ID) == "" {
			return errors.New("target id cannot be empty")
		}
		if seenTargets[t.ID] {
			return fmt.Errorf("duplicate target id %q", t.ID)
		}
		seenTargets[t.ID] = true
	}
	return nil
}

// Target returns a pointer to the configured target by ID, or the active target if id == "".
func (c *Config) Target(id string) (*TargetConfig, error) {
	if id == "" {
		id = c.ActiveTarget
	}
	for i := range c.Targets {
		if strings.EqualFold(c.Targets[i].ID, id) || strings.EqualFold(c.Targets[i].AWSTargetID, id) {
			return &c.Targets[i], nil
		}
	}
	if len(c.Targets) == 0 {
		return nil, errors.New("no targets configured in popcorn.yaml")
	}
	names := make([]string, 0, len(c.Targets))
	for _, t := range c.Targets {
		names = append(names, t.ID)
	}
	sort.Strings(names)
	return nil, fmt.Errorf("target %q not found (available: %s)", id, strings.Join(names, ", "))
}

// EffectiveParameters merges workspace-level parameters with target-specific overrides.
func (c *Config) EffectiveParameters(targetID string) map[string]any {
	merged := make(map[string]any, len(c.Parameters)+4)
	for k, v := range c.Parameters {
		merged[k] = v
	}
	if c.OrgID != "" {
		if _, exists := merged["org_id"]; !exists {
			merged["org_id"] = c.OrgID
		}
	}
	if tgt, err := c.Target(targetID); err == nil && tgt != nil {
		for k, v := range tgt.Parameters {
			merged[k] = v
		}
	}
	return merged
}
