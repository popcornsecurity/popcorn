---
schema_version: 1
id: aws/restrict-regions
slug: aws/restrict-regions
title: Restrict actions to approved Regions
provider: aws
target: scp
category: network
confidence: Partial
severity: high
byte_cost: 1905
telemetry:
  management_events: all
  global_events: true
  data_events: []
prefilter: []
parameters:
  allowed_regions:
    type: list[aws_region]
    required: true
    description: Regions approved for this target
    example:
      - us-east-1
      - us-west-2
known_footguns:
  - Global services and selected regional operations, including KMS, are exempt. DR sites and cross-Region workflows require explicit review.
compliance_mappings:
  - NIST-800-53-SC-7
---

# Restrict actions to approved Regions

Restricts regional operations to the configured Regions and includes the AWS Control Tower Region-deny action exemptions.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Resource": "*",
  "Condition": {
    "StringNotEquals": {
      "aws:RequestedRegion": "{{ params.allowed_regions }}"
    }
  },
  "NotAction": [
    "a4b:*",
    "access-analyzer:*",
    "account:*",
    "acm:*",
    "activate:*",
    "artifact:*",
    "aws-marketplace-management:*",
    "aws-marketplace:*",
    "aws-portal:*",
    "billing:*",
    "billingconductor:*",
    "budgets:*",
    "ce:*",
    "chatbot:*",
    "chime:*",
    "cloudfront:*",
    "cloudtrail:LookupEvents",
    "compute-optimizer:*",
    "config:*",
    "consoleapp:*",
    "consolidatedbilling:*",
    "cur:*",
    "datapipeline:GetAccountLimits",
    "devicefarm:*",
    "directconnect:*",
    "ec2:DescribeRegions",
    "ec2:DescribeTransitGateways",
    "ec2:DescribeVpnGateways",
    "ecr-public:*",
    "fms:*",
    "freetier:*",
    "globalaccelerator:*",
    "health:*",
    "iam:*",
    "importexport:*",
    "invoicing:*",
    "iq:*",
    "kms:*",
    "license-manager:ListReceivedLicenses",
    "lightsail:Get*",
    "mobileanalytics:*",
    "networkmanager:*",
    "notifications-contacts:*",
    "notifications:*",
    "organizations:*",
    "payments:*",
    "pricing:*",
    "quicksight:DescribeAccountSubscription",
    "resource-explorer-2:*",
    "route53-recovery-cluster:*",
    "route53-recovery-control-config:*",
    "route53-recovery-readiness:*",
    "route53:*",
    "route53domains:*",
    "s3:CreateMultiRegionAccessPoint",
    "s3:DeleteMultiRegionAccessPoint",
    "s3:DescribeMultiRegionAccessPointOperation",
    "s3:GetAccountPublicAccessBlock",
    "s3:GetBucketLocation",
    "s3:GetBucketPolicyStatus",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetMultiRegionAccessPoint",
    "s3:GetMultiRegionAccessPointPolicy",
    "s3:GetMultiRegionAccessPointPolicyStatus",
    "s3:GetStorageLensConfiguration",
    "s3:GetStorageLensDashboard",
    "s3:ListAllMyBuckets",
    "s3:ListMultiRegionAccessPoints",
    "s3:ListStorageLensConfigurations",
    "s3:PutAccountPublicAccessBlock",
    "s3:PutMultiRegionAccessPointPolicy",
    "savingsplans:*",
    "shield:*",
    "sso:*",
    "sts:*",
    "support:*",
    "supportapp:*",
    "supportplans:*",
    "sustainability:*",
    "tag:GetResources",
    "tax:*",
    "trustedadvisor:*",
    "vendor-insights:ListEntitledSecurityProfiles",
    "waf-regional:*",
    "waf:*",
    "wafv2:*"
  ]
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND (awsRegion NOT IN ({{ sql_list(params.allowed_regions) }})
AND NOT (eventSource IN ('a4b.amazonaws.com', 'access-analyzer.amazonaws.com', 'account.amazonaws.com', 'acm.amazonaws.com', 'activate.amazonaws.com', 'artifact.amazonaws.com', 'aws-marketplace-management.amazonaws.com', 'aws-marketplace.amazonaws.com', 'aws-portal.amazonaws.com', 'billing.amazonaws.com', 'billingconductor.amazonaws.com', 'budgets.amazonaws.com', 'ce.amazonaws.com', 'chatbot.amazonaws.com', 'chime.amazonaws.com', 'cloudfront.amazonaws.com', 'compute-optimizer.amazonaws.com', 'config.amazonaws.com', 'consoleapp.amazonaws.com', 'consolidatedbilling.amazonaws.com', 'cur.amazonaws.com', 'devicefarm.amazonaws.com', 'directconnect.amazonaws.com', 'ecr-public.amazonaws.com', 'fms.amazonaws.com', 'freetier.amazonaws.com', 'globalaccelerator.amazonaws.com', 'health.amazonaws.com', 'iam.amazonaws.com', 'importexport.amazonaws.com', 'invoicing.amazonaws.com', 'iq.amazonaws.com', 'kms.amazonaws.com', 'mobileanalytics.amazonaws.com', 'networkmanager.amazonaws.com', 'notifications-contacts.amazonaws.com', 'notifications.amazonaws.com', 'organizations.amazonaws.com', 'payments.amazonaws.com', 'pricing.amazonaws.com', 'resource-explorer-2.amazonaws.com', 'route53-recovery-cluster.amazonaws.com', 'route53-recovery-control-config.amazonaws.com', 'route53-recovery-readiness.amazonaws.com', 'route53.amazonaws.com', 'route53domains.amazonaws.com', 'savingsplans.amazonaws.com', 'shield.amazonaws.com', 'sso.amazonaws.com', 'sts.amazonaws.com', 'support.amazonaws.com', 'supportapp.amazonaws.com', 'supportplans.amazonaws.com', 'sustainability.amazonaws.com', 'tax.amazonaws.com', 'trustedadvisor.amazonaws.com', 'waf-regional.amazonaws.com', 'waf.amazonaws.com', 'wafv2.amazonaws.com')
 OR (eventSource = 'cloudtrail.amazonaws.com' AND (eventName IN ('LookupEvents')))
 OR (eventSource = 'datapipeline.amazonaws.com' AND (eventName IN ('GetAccountLimits')))
 OR (eventSource = 'ec2.amazonaws.com' AND (eventName IN ('DescribeRegions', 'DescribeTransitGateways', 'DescribeVpnGateways')))
 OR (eventSource = 'license-manager.amazonaws.com' AND (eventName IN ('ListReceivedLicenses')))
 OR (eventSource = 'lightsail.amazonaws.com' AND (eventName LIKE 'Get%'))
 OR (eventSource = 'quicksight.amazonaws.com' AND (eventName IN ('DescribeAccountSubscription')))
 OR (eventSource = 's3.amazonaws.com' AND (eventName IN ('CreateMultiRegionAccessPoint', 'DeleteMultiRegionAccessPoint', 'DescribeMultiRegionAccessPointOperation', 'GetAccountPublicAccessBlock', 'GetBucketLocation', 'GetBucketPolicyStatus', 'GetBucketPublicAccessBlock', 'GetMultiRegionAccessPoint', 'GetMultiRegionAccessPointPolicy', 'GetMultiRegionAccessPointPolicyStatus', 'GetStorageLensConfiguration', 'GetStorageLensDashboard', 'ListAllMyBuckets', 'ListMultiRegionAccessPoints', 'ListStorageLensConfigurations', 'PutAccountPublicAccessBlock', 'PutMultiRegionAccessPointPolicy')))
 OR (eventSource = 'tag.amazonaws.com' AND (eventName IN ('GetResources')))
 OR (eventSource = 'vendor-insights.amazonaws.com' AND (eventName IN ('ListEntitledSecurityProfiles')))))
```

## Rollout Playbook

- **Telemetry.** CloudTrail event sources and names usually correspond to IAM actions. Some operations use different names or omit data events, so the matcher only estimates regional impact.
- **Affected workloads.** Global services and selected regional operations, including KMS, are exempt. DR sites and cross-Region workflows require explicit review.
- **Rollout.** Include the home Region and every active failover Region. Test emergency recovery against an isolated OU.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/controltower/latest/controlreference/primary-region-deny-policy.html)
