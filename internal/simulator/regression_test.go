package simulator

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/popcornsecurity/popcorn/internal/kernel"
	popcornkernels "github.com/popcornsecurity/popcorn/popcorn-kernels"
)

func TestTimeScopeAndPrincipalExemptions(t *testing.T) {
	cat, err := kernel.LoadCatalogFromFS(popcornkernels.FS)
	if err != nil {
		t.Fatal(err)
	}
	scp, _ := cat.GetKernel("aws/block-internet-gateway-creation")
	zero, _ := cat.GetKernel("aws/block-leave-organization")
	rcp := *scp
	rcp.ID, rcp.Target = "test-rcp", kernel.TargetRCP
	end := time.Date(2025, 2, 1, 12, 0, 0, 0, time.UTC)
	start := end.AddDate(0, 0, -30)
	const member, management = "111122223333", "999988887777"
	const role = "arn:aws:iam::111122223333:role/"
	var events []map[string]any
	add := func(id string, ts time.Time, acct, principal, issuer string) {
		events = append(events, map[string]any{
			"eventID": id, "eventTime": ts.Format(time.RFC3339Nano), "recipientAccountId": acct, "awsRegion": "us-east-1",
			"eventName": "CreateInternetGateway", "eventSource": "ec2.amazonaws.com",
			"userIdentity": map[string]any{"type": "AssumedRole", "accountId": principal,
				"sessionContext": map[string]any{"sessionIssuer": map[string]any{"arn": issuer}}},
		})
	}
	add("old", start.Add(-15*24*time.Hour), member, member, role+"dev")
	add("before", start.Add(-time.Millisecond), member, member, role+"dev")
	add("start", start, member, member, role+"dev")
	add("lookalike", end.Add(-time.Millisecond), member, member, role+"AWSServiceRoleForCloudTrail")
	add("end", end, member, member, role+"dev")
	add("wrong-account", start, "555566667777", member, role+"dev")
	add("slr", start.Add(time.Hour), member, member, role+"aws-service-role/cloudtrail.amazonaws.com/AWSServiceRoleForCloudTrail")
	add("management", start.Add(2*time.Hour), member, management, "arn:aws:iam::999988887777:role/ops")
	add("already-denied", start, member, member, role+"dev")
	events[len(events)-1]["errorCode"] = "AccessDenied"
	path := filepath.Join(t.TempDir(), "trail.json")
	data, err := json.Marshal(map[string]any{"Records": events})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	b := NewDuckDBBackend(path, "us-east-1", "")
	ctx := context.Background()
	req := SimulateRequest{End: end, WindowDays: 30, Accounts: []string{member}, ManagementAccount: management,
		Kernels: []*kernel.Kernel{scp, &rcp, zero}, IncludeSamples: true}
	rep, err := b.Simulate(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	c := rep.Coverage
	if c.TotalEvents != 5 || c.Verified || !c.WindowStart.Equal(start) || !c.WindowEnd.Equal(end) || c.MinEventTime != start.Format(time.RFC3339) || len(c.Observations) != 1 {
		t.Fatalf("coverage %+v", c)
	}
	a, r, z := rep.Results[0], rep.Results[1], rep.Results[2]
	if a.RawHits != 2 || a.UnwaivedHits != 2 || a.ExemptHits != 2 || a.Verdict != VerdictImpacted || len(a.SampleHits) != 2 || a.SampleHits[0].EventID != "lookalike" || a.SampleHits[1].EventID != "start" {
		t.Fatalf("unexpected SCP result %+v", a)
	}
	if r.RawHits != 4 || r.ExemptHits != 0 || len(r.SampleHits) != 4 {
		t.Fatalf("SCP exemption leaked to RCP %+v", r)
	}
	if z.Verdict != VerdictInsufficientCoverage || len(rep.CleanBatch) != 0 {
		t.Fatalf("unexpected zero-hit verdict %+v", z)
	}
	for _, opt := range rep.ConflictCards[2].Options {
		if opt.Action == "waive" {
			t.Fatal("no waiver for a coverage gap")
		}
	}
	inspect := InspectRequest{Kernel: scp, Accounts: req.Accounts, End: end, WindowDays: 30, ManagementAccount: management, IncludeExempt: true}
	hits, err := b.Inspect(ctx, inspect)
	if err != nil || len(hits) != 4 || !hits[1].Exempt || !hits[2].Exempt {
		t.Fatalf("audit %+v %v", hits, err)
	}
	inspect.End = end.Add(100 * time.Millisecond)
	justAfter, err := b.Inspect(ctx, inspect)
	if err != nil || len(justAfter) != 4 || justAfter[0].EventID != "end" || justAfter[3].EventID == "start" {
		t.Fatalf("subsecond boundary %+v %v", justAfter, err)
	}
	inspect.End = end
	inspect.WindowDays = 1
	hits, err = b.Inspect(ctx, inspect)
	if err != nil || len(hits) != 1 || hits[0].EventID != "lookalike" {
		t.Fatalf("1-day audit %+v %v", hits, err)
	}
	for _, query := range []string{rep.QuerySQL, func() string {
		q, _ := BuildInspectSQL("test", InspectRequest{Kernel: scp, End: end, WindowDays: 30})
		return q
	}()} {
		if !strings.Contains(query, ">= TIMESTAMP '2025-01-02 12:00:00'") || !strings.Contains(query, "< TIMESTAMP '2025-02-01 12:00:00'") {
			t.Fatal(query)
		}
	}
}

func TestCoverageRequiresIndependentDeliveryEvidence(t *testing.T) {
	end := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	valid := CoverageEvidence{Source: "org.logs", From: end.AddDate(0, 0, -30), Through: end, Accounts: []string{"111122223333"}, AllRegions: true, GlobalServices: true, AllManagementEvents: true, DeliveryHealthy: true}
	cases := map[string]func(*CoverageEvidence){
		"valid":           func(e *CoverageEvidence) {},
		"wrong source":    func(e *CoverageEvidence) { e.Source = "another.table" },
		"late start":      func(e *CoverageEvidence) { e.From = e.From.Add(time.Second) },
		"early end":       func(e *CoverageEvidence) { e.Through = e.Through.Add(-time.Second) },
		"future":          func(e *CoverageEvidence) { e.Through = time.Now().Add(time.Hour) },
		"missing account": func(e *CoverageEvidence) { e.Accounts = nil },
		"single region":   func(e *CoverageEvidence) { e.AllRegions = false },
		"no global":       func(e *CoverageEvidence) { e.GlobalServices = false },
		"selectors":       func(e *CoverageEvidence) { e.AllManagementEvents = false },
		"failed delivery": func(e *CoverageEvidence) { e.DeliveryHealthy = false },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e := valid
			mutate(&e)
			req := SimulateRequest{WindowDays: 30, End: end, Evidence: &e, Accounts: valid.Accounts, Kernels: []*kernel.Kernel{{ID: "test", Confidence: kernel.ConfidenceExact}}}
			agg := newAggregate("athena", "org.logs", "", req)
			agg.add(Observation{Account: valid.Accounts[0], Region: "us-east-1", Events: 1}, nil, nil)
			r := agg.report("", req, nil)
			want := name == "valid"
			if r.Coverage.Verified != want || (r.Results[0].Verdict == VerdictNoImpact) != want {
				t.Fatalf("unexpected result %+v", r)
			}
		})
	}
	valid.Through = time.Now().UTC().Add(-time.Minute)
	req := SimulateRequest{WindowDays: 30, End: valid.Through, Evidence: &valid, Accounts: valid.Accounts}
	agg := newAggregate("athena", "org.logs", "", req)
	agg.add(Observation{Account: valid.Accounts[0], Events: 1}, nil, nil)
	if agg.report("", req, nil).Coverage.Verified {
		t.Fatal("recent unreconciled delivery")
	}
}
