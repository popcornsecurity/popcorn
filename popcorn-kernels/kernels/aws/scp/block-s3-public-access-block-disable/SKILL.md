---
schema_version: 1
id: aws/block-s3-public-access-block-disable
slug: aws/block-s3-public-access-block-disable
title: Freeze S3 Block Public Access settings
provider: aws
target: scp
category: data
confidence: Exact
severity: high
byte_cost: 108
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: s3.amazonaws.com
    names:
      - PutPublicAccessBlock
      - DeletePublicAccessBlock
      - PutAccountPublicAccessBlock
      - DeleteAccountPublicAccessBlock
      - PutBucketPublicAccessBlock
      - DeleteBucketPublicAccessBlock
  - source: s3control.amazonaws.com
    names:
      - PutPublicAccessBlock
      - DeletePublicAccessBlock
      - PutAccountPublicAccessBlock
      - DeleteAccountPublicAccessBlock
      - PutBucketPublicAccessBlock
      - DeleteBucketPublicAccessBlock
parameters: {}
known_footguns:
  - The same permissions authorize strengthening and weakening the settings. Terraform reapplying an identical configuration can be denied.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Freeze S3 Block Public Access settings

Protects account and bucket Block Public Access configuration after the four settings are enabled. The IAM permissions cover both updates and deletion.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "s3:PutAccountPublicAccessBlock",
    "s3:PutBucketPublicAccessBlock"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND (eventSource IN ('s3.amazonaws.com', 's3control.amazonaws.com') AND eventName IN ('PutPublicAccessBlock', 'DeletePublicAccessBlock', 'PutAccountPublicAccessBlock', 'DeleteAccountPublicAccessBlock', 'PutBucketPublicAccessBlock', 'DeleteBucketPublicAccessBlock'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** The same permissions authorize strengthening and weakening the settings. Terraform reapplying an identical configuration can be denied.
- **Rollout.** Enable and verify all four settings at the account and bucket level before attaching the rule. Inspect account provisioning jobs.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html)
