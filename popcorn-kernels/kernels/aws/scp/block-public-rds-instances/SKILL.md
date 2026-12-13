---
schema_version: 1
id: aws/block-public-rds-instances
slug: aws/block-public-rds-instances
title: Block publicly accessible RDS instance creation
provider: aws
target: scp
category: data
confidence: Partial
severity: high
byte_cost: 119
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: rds.amazonaws.com
    names:
      - CreateDBInstance
parameters: {}
known_footguns:
  - Database onboarding may depend on public endpoints. RDS exposes this condition on creation. Later modifications require separate monitoring.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Block publicly accessible RDS instance creation

Denies RDS instance creation when the IAM request context resolves PubliclyAccessible to true.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "rds:CreateDBInstance",
  "Resource": "*",
  "Condition": {
    "Bool": {
      "rds:PubliclyAccessible": "true"
    }
  }
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'rds.amazonaws.com'
AND (eventName = 'CreateDBInstance' AND COALESCE(json_extract_scalar(requestParameters, '$.publiclyAccessible'), 'true') = 'true')
```

## Rollout Playbook

- **Telemetry.** A missing PubliclyAccessible parameter can inherit a service default. The matcher surfaces those launches for review.
- **Affected workloads.** Database onboarding may depend on public endpoints. RDS exposes this condition on creation. Later modifications require separate monitoring.
- **Rollout.** Test each subnet group and engine combination. Audit existing instances and review changes to their public-access setting.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_rds.html)
