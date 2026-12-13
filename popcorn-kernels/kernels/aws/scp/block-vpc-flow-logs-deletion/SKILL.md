---
schema_version: 1
id: aws/block-vpc-flow-logs-deletion
slug: aws/block-vpc-flow-logs-deletion
title: Protect VPC flow logs
provider: aws
target: scp
category: network
confidence: Exact
severity: high
byte_cost: 62
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: ec2.amazonaws.com
    names:
      - DeleteFlowLogs
parameters: {}
known_footguns:
  - Changing a flow log destination or traffic filter often replaces the flow log.
compliance_mappings:
  - NIST-800-53-SC-7
---

# Protect VPC flow logs

Prevents removal of VPC flow log configurations.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "ec2:DeleteFlowLogs",
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'ec2.amazonaws.com'
AND (eventName IN ('DeleteFlowLogs'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Changing a flow log destination or traffic filter often replaces the flow log.
- **Rollout.** Plan a migration with overlapping delivery, then scope any deletion window to the migration role.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)
