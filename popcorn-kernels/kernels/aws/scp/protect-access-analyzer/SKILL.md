---
schema_version: 1
id: aws/protect-access-analyzer
slug: aws/protect-access-analyzer
title: Protect IAM Access Analyzer analyzers
provider: aws
target: scp
category: logging
confidence: Exact
severity: critical
byte_cost: 74
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: access-analyzer.amazonaws.com
    names:
      - DeleteAnalyzer
parameters: {}
known_footguns:
  - Renaming an analyzer in Terraform often replaces the resource and deletes the old one.
compliance_mappings:
  - NIST-800-53-AU-9
---

# Protect IAM Access Analyzer analyzers

Prevents deletion of an IAM Access Analyzer analyzer.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "access-analyzer:DeleteAnalyzer",
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'access-analyzer.amazonaws.com'
AND (eventName IN ('DeleteAnalyzer'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Renaming an analyzer in Terraform often replaces the resource and deletes the old one.
- **Rollout.** Run an analyzer replacement plan in the security tooling account and inventory delegated administrators.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiamaccessanalyzer.html)
