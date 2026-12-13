---
schema_version: 1
id: aws/protect-cloudwatch-log-retention
slug: aws/protect-cloudwatch-log-retention
title: Protect security log groups and retention
provider: aws
target: scp
category: logging
confidence: Exact
severity: critical
byte_cost: 184
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: logs.amazonaws.com
    names:
      - DeleteLogGroup
      - DeleteRetentionPolicy
parameters: {}
known_footguns:
  - Log retirement and test cleanups using either protected prefix will fail. PutRetentionPolicy can still shorten retention.
compliance_mappings:
  - NIST-800-53-AU-9
---

# Protect security log groups and retention

Protects log groups whose names begin with /aws/security/ or /aws/cloudtrail/ from removal and retention-policy deletion.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "logs:DeleteLogGroup",
    "logs:DeleteRetentionPolicy"
  ],
  "Resource": [
    "arn:aws:logs:*:*:log-group:/aws/security/*",
    "arn:aws:logs:*:*:log-group:/aws/cloudtrail/*"
  ]
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'logs.amazonaws.com'
AND (eventName IN ('DeleteLogGroup', 'DeleteRetentionPolicy') AND (json_extract_scalar(requestParameters, '$.logGroupName') LIKE '/aws/security/%' OR json_extract_scalar(requestParameters, '$.logGroupName') LIKE '/aws/cloudtrail/%'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Log retirement and test cleanups using either protected prefix will fail. PutRetentionPolicy can still shorten retention.
- **Rollout.** Confirm the prefix inventory and move ephemeral log groups outside the protected paths.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html)
