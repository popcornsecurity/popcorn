---
schema_version: 1
id: aws/protect-aws-config
slug: aws/protect-aws-config
title: Protect AWS Config recording and delivery
provider: aws
target: scp
category: logging
confidence: Exact
severity: critical
byte_cost: 146
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: config.amazonaws.com
    names:
      - StopConfigurationRecorder
      - DeleteConfigurationRecorder
      - DeleteDeliveryChannel
parameters: {}
known_footguns:
  - Replacing an AWS Config delivery channel or recorder requires tearing down the previous resource.
compliance_mappings:
  - NIST-800-53-AU-9
---

# Protect AWS Config recording and delivery

Keeps Config recorders and their delivery channels available in member accounts.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "config:StopConfigurationRecorder",
    "config:DeleteConfigurationRecorder",
    "config:DeleteDeliveryChannel"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'config.amazonaws.com'
AND (eventName IN ('StopConfigurationRecorder', 'DeleteConfigurationRecorder', 'DeleteDeliveryChannel'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Replacing an AWS Config delivery channel or recorder requires tearing down the previous resource.
- **Rollout.** Inspect proposed replacements in the IaC plan and review service-managed recorders separately.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_config.html)
