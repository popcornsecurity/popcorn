---
schema_version: 1
id: aws/block-kms-key-deletion-and-disable
slug: aws/block-kms-key-deletion-and-disable
title: Protect critical KMS keys from early deletion
provider: aws
target: scp
category: data
confidence: Partial
severity: high
byte_cost: 384
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: kms.amazonaws.com
    names:
      - DisableKey
      - ScheduleKeyDeletion
parameters: {}
known_footguns:
  - Key retirement automation and disaster recovery tests may intentionally disable critical keys. Removing the tag can change the scope of enforcement.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Protect critical KMS keys from early deletion

Denies disabling keys tagged popcorn-critical=true and scheduling their deletion with a waiting period under 30 days.

## Policy Statement

```json policy
[
  {
    "Effect": "Deny",
    "Action": "kms:DisableKey",
    "Resource": "arn:aws:kms:*:*:key/*",
    "Condition": {
      "StringEquals": {
        "aws:ResourceTag/popcorn-critical": "true"
      }
    }
  },
  {
    "Effect": "Deny",
    "Action": "kms:ScheduleKeyDeletion",
    "Resource": "arn:aws:kms:*:*:key/*",
    "Condition": {
      "StringEquals": {
        "aws:ResourceTag/popcorn-critical": "true"
      },
      "NumericLessThan": {
        "kms:ScheduleKeyDeletionPendingWindowInDays": "30"
      }
    }
  }
]
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'kms.amazonaws.com'
AND (eventName = 'DisableKey' OR (eventName = 'ScheduleKeyDeletion' AND regexp_like(json_extract_scalar(requestParameters, '$.pendingWindowInDays'), '^(7|8|9|1[0-9]|2[0-9])$')))
```

## Rollout Playbook

- **Telemetry.** CloudTrail does not include the historical resource tags in each request. Confirm that a matched key carried the critical tag on the event date.
- **Affected workloads.** Key retirement automation and disaster recovery tests may intentionally disable critical keys. Removing the tag can change the scope of enforcement.
- **Rollout.** Apply and protect the critical key tag, verify key owners, then exercise the 30-day retirement workflow.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_kms.html)
