---
schema_version: 1
id: aws/block-root-api-usage
slug: aws/block-root-api-usage
title: Block member account root API calls
provider: aws
target: scp
category: identity
confidence: Partial
severity: critical
byte_cost: 112
telemetry:
  management_events: all
  global_events: true
  data_events: []
prefilter: []
parameters: {}
known_footguns:
  - Root-only account recovery, billing and credential operations require a separately reviewed recovery path.
compliance_mappings:
  - NIST-800-53-AC-6
---

# Block member account root API calls

Denies actions performed by the root identity in member accounts.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "*",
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
AND (userIdentity.type = 'Root')
```

## Rollout Playbook

- **Telemetry.** A management trail captures root management requests. Unlogged data-plane calls and sign-in events make the match an approximation of all IAM-authorized actions.
- **Affected workloads.** Root-only account recovery, billing and credential operations require a separately reviewed recovery path.
- **Rollout.** Inventory root-only procedures, test centralized root access, then apply to a disposable member account before rollout.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html)
