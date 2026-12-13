package awsorg_test

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/popcornsecurity/popcorn/internal/config"
	awsorg "github.com/popcornsecurity/popcorn/internal/org/aws"
)

type fakeOrgs struct{}

func (fakeOrgs) DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	return &organizations.DescribeOrganizationOutput{
		Organization: &orgtypes.Organization{
			Id:              aws.String("o-live998877"),
			MasterAccountId: aws.String("000011112222"),
		},
	}, nil
}

func (fakeOrgs) ListRoots(context.Context, *organizations.ListRootsInput, ...func(*organizations.Options)) (*organizations.ListRootsOutput, error) {
	return &organizations.ListRootsOutput{
		Roots: []orgtypes.Root{{Id: aws.String("r-abcd"), Name: aws.String("Root")}},
	}, nil
}

func (fakeOrgs) ListOrganizationalUnitsForParent(_ context.Context, in *organizations.ListOrganizationalUnitsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListOrganizationalUnitsForParentOutput, error) {
	if aws.ToString(in.ParentId) != "r-abcd" {
		return &organizations.ListOrganizationalUnitsForParentOutput{}, nil
	}
	return &organizations.ListOrganizationalUnitsForParentOutput{
		OrganizationalUnits: []orgtypes.OrganizationalUnit{
			{Id: aws.String("ou-abcd-prod0001"), Name: aws.String("Production")},
			{Id: aws.String("ou-abcd-sand0001"), Name: aws.String("Sandbox")},
		},
	}, nil
}

func (fakeOrgs) ListAccountsForParent(_ context.Context, in *organizations.ListAccountsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsForParentOutput, error) {
	if aws.ToString(in.ParentId) == "ou-abcd-sand0001" {
		return &organizations.ListAccountsForParentOutput{
			Accounts: []orgtypes.Account{
				{Id: aws.String("111122223333"), Status: orgtypes.AccountStatusActive},
			},
		}, nil
	}
	return &organizations.ListAccountsForParentOutput{
		Accounts: []orgtypes.Account{
			{Id: aws.String("000011112222"), Status: orgtypes.AccountStatusActive}, // mgmt account must be filtered out
			{Id: aws.String("444455556666"), Status: orgtypes.AccountStatusActive},
		},
	}, nil
}

func (fakeOrgs) ListPoliciesForTarget(_ context.Context, in *organizations.ListPoliciesForTargetInput, _ ...func(*organizations.Options)) (*organizations.ListPoliciesForTargetOutput, error) {
	if in.Filter == orgtypes.PolicyTypeResourceControlPolicy {
		return &organizations.ListPoliciesForTargetOutput{
			Policies: []orgtypes.PolicySummary{{Id: aws.String("p-rcpfull"), Name: aws.String("RCPFullAWSAccess")}},
		}, nil
	}
	return &organizations.ListPoliciesForTargetOutput{
		Policies: []orgtypes.PolicySummary{
			{Id: aws.String("p-FullAWSAccess"), Name: aws.String("FullAWSAccess")},
			{Id: aws.String("p-existing1"), Name: aws.String("ExistingBaseline")},
		},
	}, nil
}

type fakeIAM struct{}

func (fakeIAM) ListRoles(context.Context, *iam.ListRolesInput, ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	return &iam.ListRolesOutput{
		Roles: []iamtypes.Role{
			{RoleName: aws.String("AWSReservedSSO_AWSAdministratorAccess_9f8e7d6c")},
			{RoleName: aws.String("OrganizationAccountAccessRole")},
			{RoleName: aws.String("AppWorkerRole")},
		},
	}, nil
}

type fakeCloudTrail struct{}

func (fakeCloudTrail) DescribeTrails(context.Context, *cloudtrail.DescribeTrailsInput, ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error) {
	return &cloudtrail.DescribeTrailsOutput{
		TrailList: []cttypes.Trail{
			{
				Name:                       aws.String("org-security-trail"),
				S3BucketName:               aws.String("acme-org-cloudtrail"),
				IsOrganizationTrail:        aws.Bool(true),
				IsMultiRegionTrail:         aws.Bool(true),
				IncludeGlobalServiceEvents: aws.Bool(true),
			},
		},
	}, nil
}

type fakeSTS struct{}

func (fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{
		Account: aws.String("000011112222"),
		Arn:     aws.String("arn:aws:sts::000011112222:assumed-role/SecurityAudit/me"),
	}, nil
}

func TestAWSDiscoveryAndSlotAccounting(t *testing.T) {
	rep, err := awsorg.Discover(context.Background(), awsorg.DiscoveryOptions{
		Clients: &awsorg.Clients{
			Organizations: fakeOrgs{},
			IAM:           fakeIAM{},
			CloudTrail:    fakeCloudTrail{},
			STS:           fakeSTS{},
		},
	})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if rep.OrgID != "o-live998877" {
		t.Fatalf("expected OrgID o-live998877, got %s", rep.OrgID)
	}
	if len(rep.Targets) != 2 || rep.Targets[0].Slug != "sandbox" {
		t.Fatalf("expected Sandbox canary OU sorted first, got %+v", rep.Targets)
	}
	if len(rep.Targets[1].Accounts) != 1 || rep.Targets[1].Accounts[0] != "444455556666" {
		t.Fatalf("expected management account excluded from Production OU, got %v", rep.Targets[1].Accounts)
	}
	if rep.Targets[0].ExistingSCPAttachments != 2 || rep.Targets[0].ExistingRCPAttachments != 1 {
		t.Fatalf("unexpected existing policy counts: %+v", rep.Targets[0])
	}

	cfg := config.DefaultAWSConfig("", "us-east-1")
	rep.ApplyToConfig(cfg)
	if cfg.Logs.Backend != "duckdb" || cfg.Logs.EventsPath != "s3://acme-org-cloudtrail/AWSLogs/o-live998877/{account}/CloudTrail/*/*/*/*/*.json.gz" || cfg.ManagementAccount != "000011112222" || len(cfg.BreakGlassPrincipals) == 0 {
		t.Fatalf("incomplete automatic setup %+v", cfg)
	}
	if cfg.ActiveTarget != "sandbox" {
		t.Fatalf("expected active target sandbox, got %s", cfg.ActiveTarget)
	}
	sand, _ := cfg.Target("sandbox")
	if got := sand.AvailableSlots("scp", 5); got != 3 {
		t.Fatalf("expected 3 available SCP slots (5 - 2 existing), got %d", got)
	}
	if got := sand.AvailableSlots("rcp", 5); got != 4 {
		t.Fatalf("expected 4 available RCP slots (5 - 1 RCPFullAWSAccess), got %d", got)
	}
}

type nestedOrgs struct{ fakeOrgs }

func (n nestedOrgs) ListOrganizationalUnitsForParent(ctx context.Context, in *organizations.ListOrganizationalUnitsForParentInput, opts ...func(*organizations.Options)) (*organizations.ListOrganizationalUnitsForParentOutput, error) {
	if aws.ToString(in.ParentId) == "ou-abcd-sand0001" {
		if in.NextToken == nil {
			return &organizations.ListOrganizationalUnitsForParentOutput{NextToken: aws.String("page2")}, nil
		}
		return &organizations.ListOrganizationalUnitsForParentOutput{OrganizationalUnits: []orgtypes.OrganizationalUnit{{Id: aws.String("ou-abcd-team0001"), Name: aws.String("Team")}}}, nil
	}
	return n.fakeOrgs.ListOrganizationalUnitsForParent(ctx, in, opts...)
}
func (n nestedOrgs) ListAccountsForParent(ctx context.Context, in *organizations.ListAccountsForParentInput, opts ...func(*organizations.Options)) (*organizations.ListAccountsForParentOutput, error) {
	if aws.ToString(in.ParentId) == "ou-abcd-team0001" {
		if in.NextToken == nil {
			return &organizations.ListAccountsForParentOutput{NextToken: aws.String("page2")}, nil
		}
		return &organizations.ListAccountsForParentOutput{Accounts: []orgtypes.Account{{Id: aws.String("222233334444"), State: orgtypes.AccountStateActive}}}, nil
	}
	return n.fakeOrgs.ListAccountsForParent(ctx, in, opts...)
}
func TestMembershipRefreshIncludesDescendantsAndInvalidatesConfirmation(t *testing.T) {
	cfg := config.DefaultAWSConfig("", "us-east-1")
	for _, org := range []awsorg.OrganizationsAPI{fakeOrgs{}, nestedOrgs{}} {
		r, err := awsorg.Discover(context.Background(), awsorg.DiscoveryOptions{Clients: &awsorg.Clients{Organizations: org}})
		if err != nil {
			t.Fatal(err)
		}
		r.ApplyToConfig(cfg)
		if len(cfg.Targets) == 2 {
			cfg.SafetyConfirmed = true
			cfg.Targets[0].Kernels = []string{"aws/block-default-vpc-creation"}
		}
	}
	if cfg.SafetyConfirmed || len(cfg.Targets) != 3 || len(cfg.Targets[0].Accounts) != 2 || cfg.Targets[0].Accounts[1] != "222233334444" || len(cfg.Targets[0].Kernels) != 1 {
		t.Fatalf("unexpected refresh %+v", cfg)
	}
}
