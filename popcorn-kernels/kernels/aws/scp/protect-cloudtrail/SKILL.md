---
schema_version: 1
id: aws/protect-cloudtrail
slug: aws/protect-cloudtrail
title: Protect CloudTrail logging and selectors
provider: aws
target: scp
category: logging
confidence: Exact
severity: critical
byte_cost: 149
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: cloudtrail.amazonaws.com
    names:
      - StopLogging
      - DeleteTrail
      - UpdateTrail
      - PutEventSelectors
parameters: {}
known_footguns:
  - Trail migration, central logging updates and CloudFormation stack replacement call the same APIs.
compliance_mappings:
  - NIST-800-53-AU-9
---

# Protect CloudTrail logging and selectors

Protects trail configuration, delivery and event selection from member-account changes.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "cloudtrail:StopLogging",
    "cloudtrail:DeleteTrail",
    "cloudtrail:UpdateTrail",
    "cloudtrail:PutEventSelectors"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'cloudtrail.amazonaws.com'
AND (eventName IN ('StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Trail migration, central logging updates and CloudFormation stack replacement call the same APIs.
- **Rollout.** Run a trail update in a staging account and scope any temporary exception to its deployment role and account.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudtrail.html)
