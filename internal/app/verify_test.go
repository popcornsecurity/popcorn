package app_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/popcornsecurity/popcorn/internal/app"
)

type policies struct {
	name, content string
	denied        bool
}

func (p policies) ListPoliciesForTarget(_ context.Context, in *organizations.ListPoliciesForTargetInput, _ ...func(*organizations.Options)) (*organizations.ListPoliciesForTargetOutput, error) {
	if p.denied {
		return nil, errors.New("access denied")
	}
	if in.NextToken == nil {
		return &organizations.ListPoliciesForTargetOutput{NextToken: aws.String("second")}, nil
	}
	result := &organizations.ListPoliciesForTargetOutput{}
	if p.name != "" {
		result.Policies = []orgtypes.PolicySummary{{Name: &p.name, Id: aws.String("p-12345")}}
	}
	return result, nil
}
func (p policies) DescribePolicy(context.Context, *organizations.DescribePolicyInput, ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	return &organizations.DescribePolicyOutput{Policy: &orgtypes.Policy{Content: &p.content}}, nil
}

func TestOnlyAWSVerificationReportsDeployment(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "popcorn.yaml")
	if _, err := app.InitWorkspace(ctx, app.InitOptions{ConfigPath: path, Demo: true}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(data), "- id: sandbox", "- id: sandbox\n      deployed: true", 1)
	if old == string(data) {
		t.Fatal("missing fixture")
	}
	if err := os.WriteFile(path, []byte(old), 0644); err != nil {
		t.Fatal(err)
	}
	svc, err := app.Open(ctx, app.Options{ConfigPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if svc.Config.Targets[0].LegacyDeployed {
		t.Fatal("trusted old flag")
	}
	yes := true
	if err := svc.Configure(app.ConfigureUpdate{Kernels: []string{"aws/block-leave-organization"}, SafetyConfirmed: &yes}); err != nil {
		t.Fatal(err)
	}
	receipt, _, err := svc.Compile(app.CompileRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || strings.Contains(string(data), "deployed:") {
		t.Fatalf("incorrect persisted state %v", err)
	}
	st, err := svc.Status(ctx)
	if err != nil || !st.Ladder[0].Compiled || st.Ladder[0].Deployment != "UNKNOWN" {
		t.Fatalf("status %v %v", err, st)
	}
	svc.Config.Mode = "aws"
	svc.Config.Targets[0].ExistingSCPAttachments = svc.Config.Budget.MaxAttachments
	p := receipt.Policies[0]
	for _, test := range []struct {
		reader policies
		want   string
	}{
		{policies{}, "NOT_ATTACHED"},
		{policies{name: p.Name, content: " " + p.MinifiedJSON}, "DEPLOYED"},
		{policies{name: p.Name, content: "{}"}, "DRIFTED"},
		{policies{name: p.Name, content: "bad json"}, "UNKNOWN"},
		{policies{denied: true}, "UNKNOWN"},
	} {
		v, err := svc.Verify(ctx, "", test.reader)
		if err != nil || v.Deployment != test.want {
			t.Fatalf("expected %s, got %+v %v", test.want, v, err)
		}
	}
}
