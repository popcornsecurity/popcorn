---
schema_version: 1
id: aws/block-root-access-keys
slug: aws/block-root-access-keys
title: Block access key creation by root
provider: aws
target: scp
category: identity
confidence: Exact
severity: critical
byte_cost: 130
telemetry:
  management_events: write
  global_events: true
  data_events: []
prefilter:
  - source: iam.amazonaws.com
    names:
      - CreateAccessKey
parameters: {}
known_footguns:
  - Account recovery procedures that create keys from a root session will fail.
compliance_mappings:
  - NIST-800-53-AC-6
---

# Block access key creation by root

Prevents a member account root principal from issuing a new access key.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "iam:CreateAccessKey",
  "Resource": "*",
  "Condition": {
    "ArnLike": {
      "aws:PrincipalArn": "arn:aws:iam::*:root"
    }
  }
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'iam.amazonaws.com'
AND (eventName = 'CreateAccessKey' AND userIdentity.type = 'Root')
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Account recovery procedures that create keys from a root session will fail.
- **Rollout.** Remove stored root keys and test recovery through the management account before targeting a member OU.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html)
