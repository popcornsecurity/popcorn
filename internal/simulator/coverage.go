package simulator

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/popcornsecurity/popcorn/internal/kernel"
)

// CoverageEvidence comes from the log delivery system, never from a span of
// event timestamps. Through is the exclusive end of a reconciled interval.
type CoverageEvidence struct {
	Source              string    `json:"source"`
	From                time.Time `json:"from"`
	Through             time.Time `json:"through"`
	Accounts            []string  `json:"accounts"`
	AllRegions          bool      `json:"all_regions"`
	GlobalServices      bool      `json:"global_services"`
	AllManagementEvents bool      `json:"all_management_events"`
	DeliveryHealthy     bool      `json:"delivery_healthy"`
}

type Observation struct {
	Account string `json:"account"`
	Region  string `json:"region"`
	First   string `json:"first_event"`
	Last    string `json:"last_event"`
	Events  int    `json:"events"`
}

func window(days int, end time.Time) (time.Time, time.Time, error) {
	if days == 0 {
		days = 30
	}
	if days < 1 || days > 3650 {
		return time.Time{}, time.Time{}, fmt.Errorf("window_days must be between 1 and 3650")
	}
	if end.IsZero() {
		end = time.Now()
	}
	end = end.UTC().Truncate(time.Millisecond)
	return end.AddDate(0, 0, -days), end, nil
}

type aggregate struct {
	coverage CoverageProvenance
	counts   map[string][2]int
	exempt   map[string]int
}

func newAggregate(backend, source, output string, req SimulateRequest) *aggregate {
	start, end, _ := window(req.WindowDays, req.End)
	return &aggregate{coverage: CoverageProvenance{Backend: backend, SourceLocation: source, OutputLocation: output, WindowDays: int(end.Sub(start).Hours() / 24), WindowStart: start, WindowEnd: end, Synthetic: req.Synthetic}, counts: map[string][2]int{}, exempt: map[string]int{}}
}

func (a *aggregate) add(obs Observation, compiled []compiledKernelPredicate, values []int) {
	c := &a.coverage
	c.TotalEvents += obs.Events
	c.Observations = append(c.Observations, obs)
	if c.MinEventTime == "" || obs.First < c.MinEventTime {
		c.MinEventTime = obs.First
	}
	if obs.Last > c.MaxEventTime {
		c.MaxEventTime = obs.Last
	}
	for i, k := range compiled {
		id := k.Kernel.ID
		n := a.counts[id]
		n[0] += values[3*i]
		n[1] += values[3*i+1]
		a.counts[id] = n
		a.exempt[id] += values[3*i+2]
	}
}

func (a *aggregate) report(sql string, req SimulateRequest, samples map[string][]HitEvent) *SimulationReport {
	c := &a.coverage
	seen := map[string]bool{}
	for _, o := range c.Observations {
		if o.Account != "" && !seen[o.Account] {
			seen[o.Account] = true
			c.ObservedAccounts = append(c.ObservedAccounts, o.Account)
		}
	}
	sort.Strings(c.ObservedAccounts)
	for _, acct := range req.Accounts {
		if !seen[acct] {
			c.MissingAccounts = append(c.MissingAccounts, acct)
		}
	}
	warn := func(s string) { c.Warnings = append(c.Warnings, s) }
	if len(req.Accounts) == 0 {
		warn("No target account inventory was supplied.")
	}
	if c.TotalEvents == 0 {
		warn("No CloudTrail events in the requested window.")
	}
	if len(c.MissingAccounts) > 0 {
		warn("No events in the window for " + strings.Join(c.MissingAccounts, ", "))
	}
	if !req.Synthetic {
		e := req.Evidence
		if e == nil {
			warn("Event timestamps cannot establish uninterrupted regional and management-event coverage. No delivery evidence was supplied.")
		} else {
			c.Evidence = e
			if e.Source != c.SourceLocation || e.From.IsZero() || e.From.After(c.WindowStart) || e.Through.Before(c.WindowEnd) || e.Through.After(time.Now().UTC()) {
				warn("Delivery evidence does not cover this source and the full requested interval.")
			}
			if !e.DeliveryHealthy || !e.AllRegions || !e.GlobalServices || !e.AllManagementEvents {
				warn("Delivery health, regions, global services or management-event selectors are incomplete.")
			}
			for _, acct := range req.Accounts {
				if !containsAccount(e.Accounts, acct) {
					warn("Delivery evidence is missing account " + acct)
				}
			}
		}
		if c.WindowEnd.After(time.Now().UTC().Add(-15 * time.Minute)) {
			warn("Recent CloudTrail records may still arrive. Recheck after delivery reconciliation.")
		}
		for _, k := range req.Kernels {
			if len(k.Telemetry.DataEvents) > 0 && k.Confidence == kernel.ConfidenceExact {
				warn("Management-event coverage cannot verify required data events.")
				break
			}
		}
	}
	c.Verified = len(c.Warnings) == 0
	rep := AssembleReport(sql, *c, req.Kernels, a.counts, samples)
	for i := range rep.Results {
		rep.Results[i].ExemptHits = a.exempt[rep.Results[i].KernelID]
	}
	for i := range rep.CleanBatch {
		rep.CleanBatch[i].ExemptHits = a.exempt[rep.CleanBatch[i].KernelID]
	}
	return rep
}

func containsAccount(accounts []string, id string) bool {
	for _, a := range accounts {
		if a == id {
			return true
		}
	}
	return false
}

func (a *aggregate) finish(req SimulateRequest, query string, inspect func(InspectRequest) ([]HitEvent, error)) (*SimulationReport, error) {
	samples := map[string][]HitEvent{}
	if req.IncludeSamples {
		limit := req.SampleLimit
		if limit <= 0 {
			limit = 5
		}
		for _, k := range req.Kernels {
			if a.counts[k.ID][0] == 0 {
				continue
			}
			hits, err := inspect(InspectRequest{Kernel: k, Parameters: req.Parameters, Accounts: req.Accounts, WindowDays: req.WindowDays, End: req.End, ManagementAccount: req.ManagementAccount, ActiveWaivers: req.ActiveWaivers, Limit: limit})
			if err != nil {
				return nil, err
			}
			samples[k.ID] = hits
		}
	}
	return a.report(query, req, samples), nil
}
