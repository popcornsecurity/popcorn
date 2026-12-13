package awsorg

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/popcornsecurity/popcorn/internal/config"
)

type OrganizationsAPI interface {
	DescribeOrganization(ctx context.Context, params *organizations.DescribeOrganizationInput, optFns ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
	ListRoots(ctx context.Context, params *organizations.ListRootsInput, optFns ...func(*organizations.Options)) (*organizations.ListRootsOutput, error)
	ListOrganizationalUnitsForParent(ctx context.Context, params *organizations.ListOrganizationalUnitsForParentInput, optFns ...func(*organizations.Options)) (*organizations.ListOrganizationalUnitsForParentOutput, error)
	ListAccountsForParent(ctx context.Context, params *organizations.ListAccountsForParentInput, optFns ...func(*organizations.Options)) (*organizations.ListAccountsForParentOutput, error)
	ListPoliciesForTarget(ctx context.Context, params *organizations.ListPoliciesForTargetInput, optFns ...func(*organizations.Options)) (*organizations.ListPoliciesForTargetOutput, error)
}

type IAMAPI interface {
	ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error)
}

type CloudTrailAPI interface {
	DescribeTrails(ctx context.Context, params *cloudtrail.DescribeTrailsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error)
}

type STSAPI interface {
	GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type Clients struct {
	Organizations OrganizationsAPI
	IAM           IAMAPI
	CloudTrail    CloudTrailAPI
	STS           STSAPI
}

type DiscoveryOptions struct {
	Profile string
	Region  string
	Clients *Clients
}

type DiscoveredTarget struct {
	Slug                   string   `json:"slug"`
	Name                   string   `json:"name"`
	AWSTargetID            string   `json:"aws_target_id"`
	TargetType             string   `json:"target_type"` // ORGANIZATIONAL_UNIT or ROOT
	Accounts               []string `json:"accounts"`
	ExistingSCPAttachments int      `json:"existing_scp_attachments"`
	ExistingRCPAttachments int      `json:"existing_rcp_attachments"`
	IsCanaryCandidate      bool     `json:"is_canary_candidate"`
}

type DiscoveredTrail struct {
	Logging                    *bool  `json:"logging,omitempty"`
	LatestDeliveryError        string `json:"latest_delivery_error,omitempty"`
	AllManagementEvents        *bool  `json:"all_management_events,omitempty"`
	Name                       string `json:"name"`
	S3BucketName               string `json:"s3_bucket_name"`
	S3KeyPrefix                string `json:"s3_key_prefix,omitempty"`
	S3URI                      string `json:"s3_uri"`
	IsOrganizationTrail        bool   `json:"is_organization_trail"`
	IsMultiRegionTrail         bool   `json:"is_multi_region_trail"`
	IncludeGlobalServiceEvents bool   `json:"include_global_service_events"`
}

type DiscoveryReport struct {
	CallerAccountID     string             `json:"caller_account_id"`
	CallerARN           string             `json:"caller_arn"`
	OrgID               string             `json:"org_id"`
	ManagementAccountID string             `json:"management_account_id,omitempty"`
	RootID              string             `json:"root_id,omitempty"`
	Targets             []DiscoveredTarget `json:"targets"`
	CandidateBreakGlass []string           `json:"candidate_break_glass"`
	Trails              []DiscoveredTrail  `json:"trails,omitempty"`
	Warnings            []string           `json:"warnings,omitempty"`
}

// Discover performs read-only AWS Organizations, IAM, STS, and CloudTrail discovery for Checkpoint 1 (Safety Setup).
func Discover(ctx context.Context, opts DiscoveryOptions) (*DiscoveryReport, error) {
	clients := opts.Clients
	if clients == nil {
		var loadOpts []func(*awsconfig.LoadOptions) error
		if opts.Region != "" {
			loadOpts = append(loadOpts, awsconfig.WithRegion(opts.Region))
		}
		if opts.Profile != "" {
			loadOpts = append(loadOpts, awsconfig.WithSharedConfigProfile(opts.Profile))
		}
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
		if err != nil {
			return nil, fmt.Errorf("load AWS config: %w", err)
		}
		clients = &Clients{
			Organizations: organizations.NewFromConfig(awsCfg),
			IAM:           iam.NewFromConfig(awsCfg),
			CloudTrail:    cloudtrail.NewFromConfig(awsCfg),
			STS:           sts.NewFromConfig(awsCfg),
		}
	}

	rep := &DiscoveryReport{}

	if clients.STS != nil {
		idOut, err := clients.STS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil {
			return nil, fmt.Errorf("sts GetCallerIdentity: %w", err)
		}
		rep.CallerAccountID = aws.ToString(idOut.Account)
		rep.CallerARN = aws.ToString(idOut.Arn)
	}

	if clients.Organizations != nil {
		orgOut, err := clients.Organizations.DescribeOrganization(ctx, &organizations.DescribeOrganizationInput{})
		if err != nil {
			return nil, fmt.Errorf("organizations DescribeOrganization: %w", err)
		}
		if orgOut.Organization != nil {
			rep.OrgID = aws.ToString(orgOut.Organization.Id)
			rep.ManagementAccountID = aws.ToString(orgOut.Organization.MasterAccountId)
		}

		roots := organizations.NewListRootsPaginator(clients.Organizations, &organizations.ListRootsInput{})
		for roots.HasMorePages() {
			page, err := roots.NextPage(ctx)
			if err != nil {
				return nil, fmt.Errorf("organizations ListRoots: %w", err)
			}
			for _, root := range page.Roots {
				id := aws.ToString(root.Id)
				if rep.RootID == "" {
					rep.RootID = id
				}
				if _, err := rep.discoverChildren(ctx, clients.Organizations, id); err != nil {
					return nil, err
				}
			}
		}
	}

	// Sort canary OUs first so Checkpoint 2 recommends staging on non-prod/Sandbox before Production
	sort.Slice(rep.Targets, func(i, j int) bool {
		if rep.Targets[i].IsCanaryCandidate != rep.Targets[j].IsCanaryCandidate {
			return rep.Targets[i].IsCanaryCandidate
		}
		if rep.Targets[i].Slug == rep.Targets[j].Slug {
			return rep.Targets[i].AWSTargetID < rep.Targets[j].AWSTargetID
		}
		return rep.Targets[i].Slug < rep.Targets[j].Slug
	})

	// Discover candidate admin / break-glass roles
	candidates := map[string]bool{}
	if clients.IAM != nil {
		rolesOut, err := clients.IAM.ListRoles(ctx, &iam.ListRolesInput{})
		if err == nil {
			for _, r := range rolesOut.Roles {
				rName := aws.ToString(r.RoleName)
				lower := strings.ToLower(rName)
				switch {
				case strings.HasPrefix(rName, "AWSReservedSSO_") && (strings.Contains(lower, "admin") || strings.Contains(lower, "emergency") || strings.Contains(lower, "breakglass")):
					prefix := rName
					if idx := strings.LastIndex(rName, "_"); idx > len("AWSReservedSSO_") {
						prefix = rName[:idx+1] + "*"
					}
					candidates["arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*/"+prefix] = true
					candidates["arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/"+prefix] = true
					candidates["arn:aws:iam::*:role/"+prefix] = true
				case rName == "OrganizationAccountAccessRole" || rName == "AWSControlTowerExecution":
					candidates["arn:aws:iam::*:role/"+rName] = true
				case strings.Contains(lower, "breakglass") || strings.Contains(lower, "break-glass") || strings.Contains(lower, "emergency"):
					candidates["arn:aws:iam::*:role/"+rName] = true
				}
			}
		} else {
			rep.Warnings = append(rep.Warnings, "Unable to discover recovery roles. Check iam:ListRoles or supply verified role ARNs.")
		}
	}
	if len(candidates) == 0 {
		candidates["arn:aws:iam::*:role/AWSReservedSSO_AWSAdministratorAccess_*"] = true
		candidates["arn:aws:iam::*:role/OrganizationAccountAccessRole"] = true
	}
	for arn := range candidates {
		rep.CandidateBreakGlass = append(rep.CandidateBreakGlass, arn)
	}
	sort.Strings(rep.CandidateBreakGlass)

	// Discover CloudTrail organization/multi-region trails
	if clients.CloudTrail != nil {
		trailsOut, err := clients.CloudTrail.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{
			IncludeShadowTrails: aws.Bool(false),
		})
		if err == nil {
			for _, tr := range trailsOut.TrailList {
				bucket := aws.ToString(tr.S3BucketName)
				if bucket == "" {
					continue
				}
				prefix := strings.Trim(aws.ToString(tr.S3KeyPrefix), "/")
				s3URI := fmt.Sprintf("s3://%s/AWSLogs/", bucket)
				if prefix != "" {
					s3URI = fmt.Sprintf("s3://%s/%s/AWSLogs/", bucket, prefix)
				}
				if rep.OrgID != "" && aws.ToBool(tr.IsOrganizationTrail) {
					s3URI += rep.OrgID + "/"
				}
				dt := DiscoveredTrail{
					Name:                       aws.ToString(tr.Name),
					S3BucketName:               bucket,
					S3KeyPrefix:                prefix,
					S3URI:                      s3URI + "{account}/CloudTrail/*/*/*/*/*.json.gz",
					IsOrganizationTrail:        aws.ToBool(tr.IsOrganizationTrail),
					IsMultiRegionTrail:         aws.ToBool(tr.IsMultiRegionTrail),
					IncludeGlobalServiceEvents: aws.ToBool(tr.IncludeGlobalServiceEvents),
				}
				if checks, ok := clients.CloudTrail.(trailChecks); ok {
					dt.check(ctx, checks, tr.TrailARN, &rep.Warnings)
				}
				rep.Trails = append(rep.Trails, dt)
				if !dt.IncludeGlobalServiceEvents {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("trail %q excludes global service events", dt.Name))
				}
				if !dt.IsMultiRegionTrail {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("trail %q is single-region; multi-region trails are recommended for full simulation coverage", dt.Name))
				}
			}
		} else {
			rep.Warnings = append(rep.Warnings, "Unable to inventory trails. Check cloudtrail:DescribeTrails in the selected region.")
		}
	}

	if len(rep.Trails) == 0 {
		rep.Warnings = append(rep.Warnings, "No readable CloudTrail trail discovered. Check the home region and DescribeTrails permission, or choose an existing log source.")
	}
	return rep, nil
}

// ApplyToConfig populates discovered AWS Org ID, staged OU targets, break-glass roles, and S3 fallback paths into cfg.
func (r *DiscoveryReport) ApplyToConfig(cfg *config.Config) {
	cfg.ManagementAccount = r.ManagementAccountID
	if r.OrgID != "" {
		cfg.OrgID = r.OrgID
		if cfg.Parameters == nil {
			cfg.Parameters = map[string]any{}
		}
		cfg.Parameters["org_id"] = r.OrgID
	}
	if len(r.CandidateBreakGlass) > 0 && len(cfg.BreakGlassPrincipals) == 0 {
		cfg.BreakGlassPrincipals = append([]string(nil), r.CandidateBreakGlass...)
	}
	firstSetup := len(cfg.Targets) == 0
	used := make(map[string]bool)
	byID := make(map[string]DiscoveredTarget)
	for _, dt := range r.Targets {
		byID[dt.AWSTargetID] = dt
	}
	for i := range cfg.Targets {
		target := &cfg.Targets[i]
		used[target.ID] = true
		if target.TargetType != "ORGANIZATIONAL_UNIT" {
			continue
		}
		dt, ok := byID[target.AWSTargetID]
		if !ok {
			r.Warnings = append(r.Warnings, "OU no longer found: "+target.AWSTargetID)
		}
		if !ok || strings.Join(target.Accounts, ",") != strings.Join(dt.Accounts, ",") {
			target.Reviews = nil
			if cfg.ActiveTarget == target.ID {
				cfg.SafetyConfirmed = false
			}
		}
		target.Accounts = dt.Accounts
		target.ExistingSCPAttachments = dt.ExistingSCPAttachments
		target.ExistingRCPAttachments = dt.ExistingRCPAttachments
		delete(byID, target.AWSTargetID)
	}
	for _, dt := range r.Targets {
		if _, newTarget := byID[dt.AWSTargetID]; !newTarget {
			continue
		}
		slug := dt.Slug
		for n := 2; used[slug]; n++ {
			slug = fmt.Sprintf("%s-%d", dt.Slug, n)
		}
		used[slug] = true
		cfg.Targets = append(cfg.Targets, config.TargetConfig{
			ID: slug, Name: dt.Name, AWSTargetID: dt.AWSTargetID, TargetType: dt.TargetType,
			Accounts: dt.Accounts, ExistingSCPAttachments: dt.ExistingSCPAttachments, ExistingRCPAttachments: dt.ExistingRCPAttachments,
		})
	}
	if firstSetup && len(cfg.Targets) > 0 {
		cfg.ActiveTarget = cfg.Targets[0].ID
	}
	if (cfg.Logs.EventsPath == "" || strings.HasSuffix(cfg.Logs.EventsPath, "/**")) && len(r.Trails) > 0 {
		// Prefer organization trail first
		chosen := r.Trails[0]
		for _, tr := range r.Trails {
			if tr.IsOrganizationTrail && (!chosen.IsOrganizationTrail || tr.IsMultiRegionTrail) {
				chosen = tr
				if tr.IsMultiRegionTrail {
					break
				}
			}
		}
		if chosen.IsOrganizationTrail || (len(cfg.Targets) == 1 && len(cfg.Targets[0].Accounts) == 1 && cfg.Targets[0].Accounts[0] == r.CallerAccountID) {
			cfg.Logs.EventsPath = chosen.S3URI
			if cfg.Logs.Athena == (config.AthenaConfig{}) {
				cfg.Logs.Backend = "duckdb"
			}
		} else {
			r.Warnings = append(r.Warnings, "No organization trail covers the selected member accounts. Supply a member log source or configure an organization trail.")
		}
	}
}

// Discover the entire subtree. A parent OU policy affects descendants too.
// Fail closed if the inventory is incomplete, including a failed later page.
func (r *DiscoveryReport) discoverChildren(ctx context.Context, client OrganizationsAPI, parent string) ([]string, error) {
	var all []string
	pages := organizations.NewListOrganizationalUnitsForParentPaginator(client, &organizations.ListOrganizationalUnitsForParentInput{ParentId: &parent})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list child OUs under %s: %w", parent, err)
		}
		for _, ou := range page.OrganizationalUnits {
			id, name := aws.ToString(ou.Id), aws.ToString(ou.Name)
			members, err := r.discoverChildren(ctx, client, id)
			if err != nil {
				return nil, err
			}
			accounts := organizations.NewListAccountsForParentPaginator(client, &organizations.ListAccountsForParentInput{ParentId: &id})
			for accounts.HasMorePages() {
				batch, err := accounts.NextPage(ctx)
				if err != nil {
					return nil, fmt.Errorf("list accounts for %s: %w", id, err)
				}
				for _, a := range batch.Accounts {
					member := aws.ToString(a.Id)
					active := a.State == orgtypes.AccountStateActive || (a.State == "" && a.Status == orgtypes.AccountStatusActive)
					if member != "" && member != r.ManagementAccountID && active {
						members = append(members, member)
					}
				}
			}
			sort.Strings(members)
			all = append(all, members...)
			r.Targets = append(r.Targets, DiscoveredTarget{
				Slug: slugifyOU(name), Name: name + " OU", AWSTargetID: id, TargetType: "ORGANIZATIONAL_UNIT", Accounts: members,
				IsCanaryCandidate:      isCanaryName(name),
				ExistingSCPAttachments: r.countPolicies(ctx, client, id, orgtypes.PolicyTypeServiceControlPolicy),
				ExistingRCPAttachments: r.countPolicies(ctx, client, id, orgtypes.PolicyTypeResourceControlPolicy),
			})
		}
	}
	return all, nil
}

func (r *DiscoveryReport) countPolicies(ctx context.Context, client OrganizationsAPI, id string, kind orgtypes.PolicyType) int {
	pages := organizations.NewListPoliciesForTargetPaginator(client, &organizations.ListPoliciesForTargetInput{TargetId: &id, Filter: kind})
	n := 0
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			r.Warnings = append(r.Warnings, fmt.Sprintf("Unable to count %s attachments for %s. Check organizations:ListPoliciesForTarget. Reserving all slots.", kind, id))
			return config.DefaultMaxAttachments
		}
		n += len(page.Policies)
	}
	return n
}

func isCanaryName(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{"sandbox", "dev", "staging", "stage", "canary", "test", "nonprod", "non-prod", "lab"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func slugifyOU(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	lastDash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteRune('-')
			lastDash = true
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "ou"
	}
	return res
}

// Current configuration is diagnostic only. It cannot prove historical delivery.
type trailChecks interface {
	GetTrailStatus(context.Context, *cloudtrail.GetTrailStatusInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error)
	GetEventSelectors(context.Context, *cloudtrail.GetEventSelectorsInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetEventSelectorsOutput, error)
}

func (t *DiscoveredTrail) check(ctx context.Context, c trailChecks, arn *string, warnings *[]string) {
	warn := func(msg string) { *warnings = append(*warnings, t.Name+": "+msg) }
	status, err := c.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: arn})
	if err != nil {
		warn("delivery status unavailable. Check cloudtrail:GetTrailStatus.")
	} else {
		t.Logging = status.IsLogging
		t.LatestDeliveryError = aws.ToString(status.LatestDeliveryError)
		if !aws.ToBool(t.Logging) || t.LatestDeliveryError != "" {
			warn("logging is off or the last delivery failed")
		}
	}
	selectors, err := c.GetEventSelectors(ctx, &cloudtrail.GetEventSelectorsInput{TrailName: arn})
	if err != nil {
		warn("management-event selectors unavailable. Check cloudtrail:GetEventSelectors.")
		return
	}
	for _, s := range selectors.EventSelectors {
		if aws.ToBool(s.IncludeManagementEvents) && len(s.ExcludeManagementEventSources) == 0 && s.ReadWriteType == "All" {
			t.AllManagementEvents = aws.Bool(true)
			return
		}
	}
	if len(selectors.AdvancedEventSelectors) == 0 {
		t.AllManagementEvents = aws.Bool(false)
	}
	warn("full management-event coverage could not be confirmed")
}
