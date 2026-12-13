package app

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/popcornsecurity/popcorn/internal/config"
)

type PolicyReader interface {
	ListPoliciesForTarget(context.Context, *organizations.ListPoliciesForTargetInput, ...func(*organizations.Options)) (*organizations.ListPoliciesForTargetOutput, error)
	DescribePolicy(context.Context, *organizations.DescribePolicyInput, ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error)
}

type Verification struct {
	Target     string            `json:"target_id"`
	Deployment string            `json:"deployment"`
	Policies   map[string]string `json:"policies"`
	Warning    string            `json:"warning,omitempty"`
}

// Verify checks direct attachments and their documents against a fresh compile.
// No deployment state is inferred from a plan, repository files or legacy YAML.
func (a *App) Verify(ctx context.Context, target string, client PolicyReader) (*Verification, error) {
	// Deployed policies already consume slots. Reconstruct the intended
	// documents without requiring a second set of free attachment slots.
	view, cfg := *a, *a.Config
	cfg.Targets = append([]config.TargetConfig(nil), cfg.Targets...)
	view.Config = &cfg
	t, err := cfg.Target(target)
	if err != nil {
		return nil, err
	}
	t.ExistingSCPAttachments, t.ExistingRCPAttachments = 0, 0
	_, compiled, _, err := view.PreviewReceipt(target, "", false)
	if err != nil {
		return nil, err
	}
	out := &Verification{Target: compiled.AWSTargetID, Deployment: "UNKNOWN", Policies: map[string]string{}}
	unknown := func(err error) (*Verification, error) { out.Warning = err.Error(); return out, nil }
	if a.Config.Mode == "demo" {
		return unknown(fmt.Errorf("synthetic workspace has no AWS deployment"))
	}
	if client == nil {
		var opts []func(*awsconfig.LoadOptions) error
		if p := a.Config.Logs.AWSProfile; p != "" {
			opts = append(opts, awsconfig.WithSharedConfigProfile(p))
		}
		if r := a.Config.Logs.AWSRegion; r != "" {
			opts = append(opts, awsconfig.WithRegion(r))
		}
		cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
		if err != nil {
			return unknown(err)
		}
		client = organizations.NewFromConfig(cfg)
	}
	ids := map[string]map[string]string{}
	for _, p := range compiled.Policies {
		if ids[p.PolicyType] == nil {
			ids[p.PolicyType] = map[string]string{}
			in := &organizations.ListPoliciesForTargetInput{TargetId: &out.Target, Filter: orgtypes.PolicyType(p.PolicyType)}
			for {
				page, err := client.ListPoliciesForTarget(ctx, in)
				if err != nil {
					return unknown(err)
				}
				for _, s := range page.Policies {
					ids[p.PolicyType][aws.ToString(s.Name)] = aws.ToString(s.Id)
				}
				if page.NextToken == nil {
					break
				}
				in.NextToken = page.NextToken
			}
		}
		id := ids[p.PolicyType][p.Name]
		if id == "" {
			out.Policies[p.Name] = "MISSING"
			continue
		}
		desc, err := client.DescribePolicy(ctx, &organizations.DescribePolicyInput{PolicyId: &id})
		if err != nil {
			return unknown(err)
		}
		var actual, want any
		if desc.Policy == nil || json.Unmarshal([]byte(aws.ToString(desc.Policy.Content)), &actual) != nil || json.Unmarshal([]byte(p.MinifiedJSON), &want) != nil {
			return unknown(fmt.Errorf("unreadable policy document for %s", p.Name))
		}
		if reflect.DeepEqual(actual, want) {
			out.Policies[p.Name] = "MATCH"
		} else {
			out.Policies[p.Name] = "DRIFTED"
		}
	}
	matches, missing := 0, 0
	for _, status := range out.Policies {
		if status == "MATCH" {
			matches++
		}
		if status == "MISSING" {
			missing++
		}
	}
	switch {
	case len(out.Policies) == 0:
		return unknown(fmt.Errorf("no policies to verify"))
	case matches == len(out.Policies):
		out.Deployment = "DEPLOYED"
	case missing == len(out.Policies):
		out.Deployment = "NOT_ATTACHED"
	default:
		out.Deployment = "DRIFTED"
	}
	return out, nil
}
