package simulator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// SyntheticDemoEvents returns a deterministic 30-day CloudTrail dataset across Sandbox (111122223333)
// and Production (444455556666, 777788889999) accounts matching the brief's exact baseline:
// - 1 successful CreateDefaultVpc call by network-ci in Sandbox (111122223333)
// - 0 LeaveOrganization calls across the entire organization
// - Realistic clean operational calls across all accounts so coverage provenance is verified.
func SyntheticDemoEvents(now time.Time) []map[string]any {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := func(daysAgo int, hour int) string {
		return now.UTC().AddDate(0, 0, -daysAgo).Truncate(24 * time.Hour).Add(time.Duration(hour) * time.Hour).Format(time.RFC3339)
	}

	return []map[string]any{
		{
			"eventVersion":       "1.09",
			"eventID":            "demo-evt-0001-default-vpc",
			"eventTime":          ts(4, 14),
			"eventSource":        "ec2.amazonaws.com",
			"eventName":          "CreateDefaultVpc",
			"awsRegion":          "us-east-1",
			"sourceIPAddress":    "140.82.112.18",
			"userAgent":          "aws-sdk-go-v2/1.32.0 terraform-provider-aws/5.75.0",
			"recipientAccountId": "111122223333",
			"eventType":          "AwsApiCall",
			"readOnly":           false,
			"managementEvent":    true,
			"userIdentity": map[string]any{
				"type":        "AssumedRole",
				"principalId": "AROAR7DEMO12345:github-actions-network-ci",
				"arn":         "arn:aws:sts::111122223333:assumed-role/network-ci/github-actions-network-ci",
				"accountId":   "111122223333",
				"sessionContext": map[string]any{
					"sessionIssuer": map[string]any{
						"type":      "Role",
						"arn":       "arn:aws:iam::111122223333:role/network-ci",
						"accountId": "111122223333",
						"userName":  "network-ci",
					},
				},
			},
			"requestParameters": map[string]any{},
			"responseElements": map[string]any{
				"vpc": map[string]any{"vpcId": "vpc-0demo99887766", "isDefault": true},
			},
		},
		{
			"eventVersion":       "1.09",
			"eventID":            "demo-evt-0002-sandbox-explicit-vpc",
			"eventTime":          ts(28, 9),
			"eventSource":        "ec2.amazonaws.com",
			"eventName":          "CreateVpc",
			"awsRegion":          "us-east-1",
			"sourceIPAddress":    "140.82.112.19",
			"userAgent":          "terraform-provider-aws/5.75.0",
			"recipientAccountId": "111122223333",
			"eventType":          "AwsApiCall",
			"readOnly":           false,
			"managementEvent":    true,
			"userIdentity": map[string]any{
				"type":      "AssumedRole",
				"arn":       "arn:aws:sts::111122223333:assumed-role/platform-terraform/apply",
				"accountId": "111122223333",
				"sessionContext": map[string]any{
					"sessionIssuer": map[string]any{
						"type":      "Role",
						"arn":       "arn:aws:iam::111122223333:role/platform-terraform",
						"accountId": "111122223333",
						"userName":  "platform-terraform",
					},
				},
			},
			"requestParameters": map[string]any{
				"cidrBlock": "10.40.0.0/16",
			},
		},
		{
			"eventVersion":       "1.09",
			"eventID":            "demo-evt-0003-sandbox-ec2-imdsv2",
			"eventTime":          ts(1, 11),
			"eventSource":        "ec2.amazonaws.com",
			"eventName":          "RunInstances",
			"awsRegion":          "us-west-2",
			"sourceIPAddress":    "52.94.76.10",
			"userAgent":          "aws-cli/2.18.0",
			"recipientAccountId": "111122223333",
			"eventType":          "AwsApiCall",
			"readOnly":           false,
			"managementEvent":    true,
			"userIdentity": map[string]any{
				"type":      "AssumedRole",
				"arn":       "arn:aws:sts::111122223333:assumed-role/app-deployer/deploy-12",
				"accountId": "111122223333",
				"sessionContext": map[string]any{
					"sessionIssuer": map[string]any{
						"type":      "Role",
						"arn":       "arn:aws:iam::111122223333:role/app-deployer",
						"accountId": "111122223333",
						"userName":  "app-deployer",
					},
				},
			},
			"requestParameters": map[string]any{
				"instanceType": "t3.medium",
				"metadataOptions": map[string]any{
					"httpTokens":   "required",
					"httpEndpoint": "enabled",
				},
			},
		},
		{
			"eventVersion":       "1.09",
			"eventID":            "demo-evt-0004-prod1-ec2-imdsv2",
			"eventTime":          ts(25, 10),
			"eventSource":        "ec2.amazonaws.com",
			"eventName":          "RunInstances",
			"awsRegion":          "us-east-1",
			"sourceIPAddress":    "52.94.76.22",
			"userAgent":          "eks.amazonaws.com",
			"recipientAccountId": "444455556666",
			"eventType":          "AwsApiCall",
			"readOnly":           false,
			"managementEvent":    true,
			"userIdentity": map[string]any{
				"type":      "AssumedRole",
				"arn":       "arn:aws:sts::444455556666:assumed-role/eks-nodegroup/scale",
				"accountId": "444455556666",
				"sessionContext": map[string]any{
					"sessionIssuer": map[string]any{
						"type":      "Role",
						"arn":       "arn:aws:iam::444455556666:role/eks-nodegroup",
						"accountId": "444455556666",
						"userName":  "eks-nodegroup",
					},
				},
			},
			"requestParameters": map[string]any{
				"instanceType": "m6i.xlarge",
				"metadataOptions": map[string]any{
					"httpTokens":   "required",
					"httpEndpoint": "enabled",
				},
			},
		},
		{
			"eventVersion":       "1.09",
			"eventID":            "demo-evt-0005-prod2-cloudtrail-status",
			"eventTime":          ts(2, 16),
			"eventSource":        "cloudtrail.amazonaws.com",
			"eventName":          "GetTrailStatus",
			"awsRegion":          "us-east-1",
			"sourceIPAddress":    "52.94.76.31",
			"userAgent":          "security-audit-bot/1.0",
			"recipientAccountId": "777788889999",
			"eventType":          "AwsApiCall",
			"readOnly":           true,
			"managementEvent":    true,
			"userIdentity": map[string]any{
				"type":      "AssumedRole",
				"arn":       "arn:aws:sts::777788889999:assumed-role/SecurityAudit/check",
				"accountId": "777788889999",
				"sessionContext": map[string]any{
					"sessionIssuer": map[string]any{
						"type":      "Role",
						"arn":       "arn:aws:iam::777788889999:role/SecurityAudit",
						"accountId": "777788889999",
						"userName":  "SecurityAudit",
					},
				},
			},
		},
		{
			"eventVersion":       "1.09",
			"eventID":            "demo-evt-0006-predenied-leave-org",
			"eventTime":          ts(12, 8),
			"eventSource":        "organizations.amazonaws.com",
			"eventName":          "LeaveOrganization",
			"awsRegion":          "us-east-1",
			"sourceIPAddress":    "198.51.100.44",
			"userAgent":          "aws-cli/2.18.0",
			"errorCode":          "AccessDeniedException",
			"errorMessage":       "User is not authorized to perform: organizations:LeaveOrganization",
			"recipientAccountId": "111122223333",
			"eventType":          "AwsApiCall",
			"readOnly":           false,
			"managementEvent":    true,
			"userIdentity": map[string]any{
				"type":      "AssumedRole",
				"arn":       "arn:aws:sts::111122223333:assumed-role/DeveloperSandbox/dev",
				"accountId": "111122223333",
			},
		},
	}
}

// WriteSyntheticDemoFile writes the synthetic CloudTrail Records JSON file to destPath.
func WriteSyntheticDemoFile(destPath string, now time.Time) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	payload := map[string]any{
		"Records": SyntheticDemoEvents(now),
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(destPath, append(raw, '\n'), 0o644)
}
