package simulator

import (
	"context"
	"time"

	"github.com/popcornsecurity/popcorn/internal/kernel"
)

type Verdict string

const (
	VerdictNoImpact             Verdict = "NO_IMPACT_OBSERVED"
	VerdictInsufficientCoverage Verdict = "INSUFFICIENT_COVERAGE"
	VerdictWaived               Verdict = "WAIVED"
	VerdictImpacted             Verdict = "IMPACTED"
	VerdictNeedsReview          Verdict = "NEEDS_REVIEW"
	VerdictManualReview         Verdict = "MANUAL_REVIEW"
)

// ActiveWaiverFilter carries active waiver principal/target scopes into the simulator
// so single-pass SQL can distinguish raw historical matches from unwaived conflicts.
type ActiveWaiverFilter struct {
	WaiverID   string   `json:"waiver_id"`
	KernelID   string   `json:"kernel_id"`
	Principals []string `json:"principals"` // IAM role/user ARNs or globs
	Accounts   []string `json:"accounts,omitempty"`
}

// SimulateRequest configures a single-pass CloudTrail simulation run.
type SimulateRequest struct {
	End               time.Time
	ManagementAccount string
	Synthetic         bool
	Evidence          *CoverageEvidence
	Kernels           []*kernel.Kernel
	Parameters        map[string]any
	Accounts          []string // Optional target OU account filter
	WindowDays        int
	ActiveWaivers     []ActiveWaiverFilter
	IncludeSamples    bool
	SampleLimit       int
}

type InspectRequest struct {
	End               time.Time
	ManagementAccount string
	IncludeExempt     bool
	Kernel            *kernel.Kernel
	Parameters        map[string]any
	Accounts          []string
	WindowDays        int
	ActiveWaivers     []ActiveWaiverFilter
	Limit             int
}

type HitEvent struct {
	Exempt           bool   `json:"aws_exempt,omitempty"`
	EventID          string `json:"event_id"`
	EventTime        string `json:"event_time"`
	EventSource      string `json:"event_source"`
	EventName        string `json:"event_name"`
	AWSRegion        string `json:"aws_region"`
	AccountID        string `json:"account_id"`
	PrincipalType    string `json:"principal_type,omitempty"`
	PrincipalARN     string `json:"principal_arn"`
	SessionIssuerARN string `json:"session_issuer_arn,omitempty"`
	SourceIP         string `json:"source_ip,omitempty"`
	UserAgent        string `json:"user_agent,omitempty"`
	RequestParams    string `json:"request_parameters,omitempty"`
	Waived           bool   `json:"waived"`
}

// EffectiveIAMPrincipal returns the underlying IAM Role/User ARN when available (for waiver drafting),
// falling back to PrincipalARN.
func (h HitEvent) EffectiveIAMPrincipal() string {
	if h.SessionIssuerARN != "" {
		return h.SessionIssuerARN
	}
	return h.PrincipalARN
}

type CoverageProvenance struct {
	WindowStart      time.Time         `json:"window_start"`
	WindowEnd        time.Time         `json:"window_end_exclusive"`
	Synthetic        bool              `json:"synthetic,omitempty"`
	Evidence         *CoverageEvidence `json:"delivery_evidence,omitempty"`
	Observations     []Observation     `json:"observations,omitempty"`
	Backend          string            `json:"backend"`
	SourceLocation   string            `json:"source_location"`
	OutputLocation   string            `json:"output_location,omitempty"`
	TotalEvents      int               `json:"total_events"`
	MinEventTime     string            `json:"min_event_time,omitempty"`
	MaxEventTime     string            `json:"max_event_time,omitempty"`
	ObservedAccounts []string          `json:"observed_accounts,omitempty"`
	MissingAccounts  []string          `json:"missing_accounts,omitempty"`
	WindowDays       int               `json:"window_days"`
	Verified         bool              `json:"verified"`
	Warnings         []string          `json:"warnings,omitempty"`
}

type KernelResult struct {
	ExemptHits      int               `json:"aws_exempt_hits"`
	KernelID        string            `json:"kernel_id"`
	Title           string            `json:"title"`
	Target          kernel.TargetType `json:"target"`
	Confidence      kernel.Confidence `json:"confidence"`
	ByteCost        int               `json:"byte_cost"`
	RawHits         int               `json:"raw_hits"`
	WaivedHits      int               `json:"waived_hits"`
	UnwaivedHits    int               `json:"unwaived_hits"`
	Verdict         Verdict           `json:"verdict"`
	VerdictReason   string            `json:"verdict_reason"`
	KnownFootguns   []string          `json:"known_footguns,omitempty"`
	RolloutPlaybook string            `json:"rollout_playbook,omitempty"`
	SampleHits      []HitEvent        `json:"sample_hits,omitempty"`
	TopPrincipals   []string          `json:"top_principals,omitempty"`
}

type DecisionOption struct {
	Number      int    `json:"number"`
	Action      string `json:"action"` // "waive", "fix_or_accept", "defer"
	Label       string `json:"label"`
	Description string `json:"description"`
}

// DecisionCard represents a one-decision-at-a-time conflict or caveat card in Checkpoint 4.
type DecisionCard struct {
	CardIndex           int              `json:"card_index"`
	TotalCards          int              `json:"total_cards"`
	KernelID            string           `json:"kernel_id"`
	Title               string           `json:"title"`
	Target              string           `json:"target"`
	Confidence          string           `json:"confidence"`
	Verdict             Verdict          `json:"verdict"`
	Summary             string           `json:"summary"`
	UnwaivedHits        int              `json:"unwaived_hits"`
	SuggestedPrincipals []string         `json:"suggested_principals,omitempty"`
	SampleHits          []HitEvent       `json:"sample_hits,omitempty"`
	KnownFootguns       []string         `json:"known_footguns,omitempty"`
	Options             []DecisionOption `json:"options"`
}

type SimulationReport struct {
	QuerySQL      string             `json:"query_sql"`
	Coverage      CoverageProvenance `json:"coverage"`
	Results       []KernelResult     `json:"results"`
	CleanBatch    []KernelResult     `json:"clean_batch"`
	ConflictCards []DecisionCard     `json:"conflict_cards"`
}

type Backend interface {
	Name() string
	Simulate(ctx context.Context, req SimulateRequest) (*SimulationReport, error)
	Inspect(ctx context.Context, req InspectRequest) ([]HitEvent, error)
}
