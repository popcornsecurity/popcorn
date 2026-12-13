---
schema_version: 1
id: aws/block-iam-user-access-keys
slug: aws/block-iam-user-access-keys
title: Block new long-lived IAM credentials
provider: aws
target: scp
category: identity
confidence: Exact
severity: critical
byte_cost: 90
telemetry:
  management_events: write
  global_events: true
  data_events: []
prefilter:
  - source: iam.amazonaws.com
    names:
      - CreateAccessKey
      - CreateLoginProfile
parameters: {}
known_footguns:
  - Existing automation that rotates IAM access keys by creating a replacement key will stop.
compliance_mappings:
  - NIST-800-53-AC-6
---

# Block new long-lived IAM credentials

Prevents creation of console login profiles and IAM user access keys.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'iam.amazonaws.com'
AND (eventName IN ('CreateAccessKey', 'CreateLoginProfile'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Existing automation that rotates IAM access keys by creating a replacement key will stop.
- **Rollout.** Exercise credential rotation jobs and migrate them to a short-lived role before attaching the rule.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html)
