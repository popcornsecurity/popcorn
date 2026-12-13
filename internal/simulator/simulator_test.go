package simulator_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athenatypes "github.com/aws/aws-sdk-go-v2/service/athena/types"
	"github.com/popcornsecurity/popcorn/internal/kernel"
	"github.com/popcornsecurity/popcorn/internal/simulator"
	popcornkernels "github.com/popcornsecurity/popcorn/popcorn-kernels"
)

func TestSyntheticDemoSinglePassAndWaiverFiltering(t *testing.T) {
	cat, err := kernel.LoadCatalogFromFS(popcornkernels.FS)
	if err != nil {
		t.Fatalf("LoadCatalogFromFS: %v", err)
	}

	tmp := t.TempDir()
	demoPath := filepath.Join(tmp, "demo", "cloudtrail_events.json")
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if err := simulator.WriteSyntheticDemoFile(demoPath, now); err != nil {
		t.Fatalf("WriteSyntheticDemoFile: %v", err)
	}

	kDefaultVPC, _ := cat.GetKernel("aws/block-default-vpc-creation")
	kLeaveOrg, _ := cat.GetKernel("aws/block-leave-organization")
	kIMDSv2, _ := cat.GetKernel("aws/enforce-ec2-imdsv2")

	backend := simulator.NewDuckDBBackend(demoPath, "us-east-1", "")
	ctx := context.Background()

	rep, err := backend.Simulate(ctx, simulator.SimulateRequest{
		Kernels:    []*kernel.Kernel{kDefaultVPC, kLeaveOrg, kIMDSv2},
		Accounts:   []string{"111122223333"},
		WindowDays: 30, Synthetic: true, End: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		IncludeSamples: true,
	})
	if err != nil {
		t.Fatalf("Simulate failed: %v", err)
	}
	if !rep.Coverage.Verified {
		t.Fatalf("expected verified coverage, warnings: %v", rep.Coverage.Warnings)
	}
	if len(rep.CleanBatch) != 1 || rep.CleanBatch[0].KernelID != "aws/block-leave-organization" {
		t.Fatalf("expected only block-leave-organization in clean batch, got %+v", rep.CleanBatch)
	}
	if len(rep.ConflictCards) != 2 {
		t.Fatalf("expected 2 conflict/caveat cards (1 IMPACTED + 1 Partial NEEDS_REVIEW), got %d", len(rep.ConflictCards))
	}

	card0 := rep.ConflictCards[0]
	if card0.KernelID != "aws/block-default-vpc-creation" || card0.Verdict != simulator.VerdictImpacted || card0.UnwaivedHits != 1 {
		t.Fatalf("unexpected card0: %+v", card0)
	}
	if len(card0.SuggestedPrincipals) != 1 || card0.SuggestedPrincipals[0] != "arn:aws:iam::111122223333:role/network-ci" {
		t.Fatalf("expected suggested principal network-ci role ARN, got %v", card0.SuggestedPrincipals)
	}

	card1 := rep.ConflictCards[1]
	if card1.KernelID != "aws/enforce-ec2-imdsv2" || card1.Verdict != simulator.VerdictNeedsReview {
		t.Fatalf("Partial 0-hit kernel must never be reported SAFE; got %+v", card1)
	}

	// Now re-simulate with an active waiver for network-ci
	repWaived, err := backend.Simulate(ctx, simulator.SimulateRequest{
		Kernels:    []*kernel.Kernel{kDefaultVPC, kLeaveOrg},
		Accounts:   []string{"111122223333"},
		WindowDays: 30, Synthetic: true, End: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		IncludeSamples: true,
		ActiveWaivers: []simulator.ActiveWaiverFilter{
			{
				WaiverID:   "waive-network-ci",
				KernelID:   "aws/block-default-vpc-creation",
				Principals: []string{"arn:aws:iam::111122223333:role/network-ci"},
				Accounts:   []string{"111122223333"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Simulate with waiver failed: %v", err)
	}
	if len(repWaived.ConflictCards) != 0 {
		t.Fatalf("expected 0 conflict cards after waiving network-ci, got %+v", repWaived.ConflictCards)
	}
	if repWaived.Results[0].Verdict != simulator.VerdictWaived || repWaived.Results[0].WaivedHits != 1 || repWaived.Results[0].UnwaivedHits != 0 {
		t.Fatalf("expected WAIVED result with 1 waived hit, got %+v", repWaived.Results[0])
	}

	// Verify missing account provenance downgrades Exact 0-hit from NO_IMPACT_OBSERVED to INSUFFICIENT_COVERAGE
	repMissing, err := backend.Simulate(ctx, simulator.SimulateRequest{
		Kernels:  []*kernel.Kernel{kLeaveOrg},
		Accounts: []string{"111122223333", "999999999999"},
	})
	if err != nil {
		t.Fatalf("Simulate missing account: %v", err)
	}
	if repMissing.Results[0].Verdict != simulator.VerdictInsufficientCoverage {
		t.Fatalf("expected INSUFFICIENT_COVERAGE when account logs missing, got %s", repMissing.Results[0].Verdict)
	}
}

type mockAthenaClient struct {
	queries []string
}

func (m *mockAthenaClient) StartQueryExecution(_ context.Context, params *athena.StartQueryExecutionInput, _ ...func(*athena.Options)) (*athena.StartQueryExecutionOutput, error) {
	q := aws.ToString(params.QueryString)
	m.queries = append(m.queries, q)
	id := "qid-singlepass"
	if strings.Contains(q, "ORDER BY eventTime DESC") {
		id = "qid-inspect"
	}
	return &athena.StartQueryExecutionOutput{QueryExecutionId: aws.String(id)}, nil
}

func (m *mockAthenaClient) GetQueryExecution(_ context.Context, params *athena.GetQueryExecutionInput, _ ...func(*athena.Options)) (*athena.GetQueryExecutionOutput, error) {
	return &athena.GetQueryExecutionOutput{
		QueryExecution: &athenatypes.QueryExecution{
			QueryExecutionId: params.QueryExecutionId,
			Status: &athenatypes.QueryExecutionStatus{
				State: athenatypes.QueryExecutionStateSucceeded,
			},
			ResultConfiguration: &athenatypes.ResultConfiguration{
				OutputLocation: aws.String("s3://org-athena-results/popcorn/" + aws.ToString(params.QueryExecutionId) + ".csv"),
			},
		},
	}, nil
}

func (m *mockAthenaClient) GetQueryResults(_ context.Context, params *athena.GetQueryResultsInput, _ ...func(*athena.Options)) (*athena.GetQueryResultsOutput, error) {
	row := func(cols ...string) athenatypes.Row {
		data := make([]athenatypes.Datum, len(cols))
		for i, c := range cols {
			val := c
			data[i] = athenatypes.Datum{VarCharValue: &val}
		}
		return athenatypes.Row{Data: data}
	}
	switch aws.ToString(params.QueryExecutionId) {
	case "qid-singlepass":
		return &athena.GetQueryResultsOutput{
			ResultSet: &athenatypes.ResultSet{
				Rows: []athenatypes.Row{
					row("account_id", "observed_region", "total_events", "min_event_time", "max_event_time", "raw_hits_0", "unwaived_hits_0", "exempt_hits_0", "raw_hits_1", "unwaived_hits_1", "exempt_hits_1"),
					row("111122223333", "us-east-1", "1250", "2026-11-10T00:00:00Z", "2026-12-09T00:00:00Z", "1", "1", "0", "0", "0", "0"),
				},
			},
		}, nil
	default:
		return &athena.GetQueryResultsOutput{
			ResultSet: &athenatypes.ResultSet{
				Rows: []athenatypes.Row{
					row("event_id", "event_time", "event_source", "event_name", "aws_region", "account_id", "principal_type", "principal_arn", "session_issuer_arn", "source_ip", "user_agent", "request_parameters", "is_waived"),
					row("evt-athena-1", "2026-12-05T14:00:00Z", "ec2.amazonaws.com", "CreateDefaultVpc", "us-east-1", "111122223333", "AssumedRole", "arn:aws:sts::111122223333:assumed-role/network-ci/run-1", "arn:aws:iam::111122223333:role/network-ci", "140.82.112.18", "terraform", "{}", "false"),
				},
			},
		}, nil
	}
}

func TestAthenaBackendSinglePassAndOutputPrefix(t *testing.T) {
	cat, err := kernel.LoadCatalogFromFS(popcornkernels.FS)
	if err != nil {
		t.Fatalf("LoadCatalogFromFS: %v", err)
	}
	kDefaultVPC, _ := cat.GetKernel("aws/block-default-vpc-creation")
	kLeaveOrg, _ := cat.GetKernel("aws/block-leave-organization")

	mockClient := &mockAthenaClient{}
	backend, err := simulator.NewAthenaBackend(context.Background(), simulator.AthenaBackendConfig{
		Database:     "cloudtrail_logs",
		Table:        "organization_trail",
		WorkGroup:    "security-audit",
		OutputS3URI:  "s3://org-athena-results/popcorn/",
		PollInterval: 5 * time.Millisecond,
		Client:       mockClient,
	})
	if err != nil {
		t.Fatalf("NewAthenaBackend: %v", err)
	}

	rep, err := backend.Simulate(context.Background(), simulator.SimulateRequest{
		Kernels:    []*kernel.Kernel{kDefaultVPC, kLeaveOrg},
		Accounts:   []string{"111122223333"},
		WindowDays: 30, Synthetic: true, End: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		IncludeSamples: true,
	})
	if err != nil {
		t.Fatalf("Athena Simulate: %v", err)
	}
	if len(mockClient.queries) != 2 {
		t.Fatalf("expected one aggregation and one sample query, got %d", len(mockClient.queries))
	}
	for _, q := range mockClient.queries {
		if !strings.Contains(q, ">= TIMESTAMP '2026-11-09 12:00:00'") || !strings.Contains(q, "< TIMESTAMP '2026-12-09 12:00:00'") || !strings.Contains(q, "aws-service-role/") {
			t.Fatalf("wrong Athena scope: %s", q)
		}
	}
	if err := backend.ValidateSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q := mockClient.queries[2]; !strings.Contains(q, "json_extract_scalar(tlsDetails") || !strings.Contains(q, "LIMIT 0") {
		t.Fatalf("schema check: %s", q)
	}
	if !strings.HasPrefix(rep.Coverage.OutputLocation, "s3://org-athena-results/popcorn/") {
		t.Fatalf("expected S3 output location, got %q", rep.Coverage.OutputLocation)
	}
	if len(rep.CleanBatch) != 1 || len(rep.ConflictCards) != 1 {
		t.Fatalf("unexpected Athena report batches: clean=%d conflicts=%d", len(rep.CleanBatch), len(rep.ConflictCards))
	}
	if rep.ConflictCards[0].SuggestedPrincipals[0] != "arn:aws:iam::111122223333:role/network-ci" {
		t.Fatalf("expected Athena drill-down principal network-ci, got %v", rep.ConflictCards[0].SuggestedPrincipals)
	}
}
