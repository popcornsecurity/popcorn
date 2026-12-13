---
schema_version: 1
id: aws/protect-guardduty
slug: aws/protect-guardduty
title: Protect GuardDuty detectors and monitoring
provider: aws
target: scp
category: logging
confidence: Exact
severity: critical
byte_cost: 222
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: guardduty.amazonaws.com
    names:
      - DeleteDetector
      - DisassociateFromMasterAccount
      - DisassociateFromAdministratorAccount
      - StopMonitoringMembers
      - UpdateDetector
parameters: {}
known_footguns:
  - GuardDuty exposes one permission for enabling and disabling detector features. This rule also blocks legitimate detector updates.
compliance_mappings:
  - NIST-800-53-AU-9
---

# Protect GuardDuty detectors and monitoring

Freezes detector updates and removal, member monitoring stops and disassociation.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "guardduty:DeleteDetector",
    "guardduty:DisassociateFromMasterAccount",
    "guardduty:DisassociateFromAdministratorAccount",
    "guardduty:StopMonitoringMembers",
    "guardduty:UpdateDetector"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'guardduty.amazonaws.com'
AND (eventName IN ('DeleteDetector', 'DisassociateFromMasterAccount', 'DisassociateFromAdministratorAccount', 'StopMonitoringMembers', 'UpdateDetector'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** GuardDuty exposes one permission for enabling and disabling detector features. This rule also blocks legitimate detector updates.
- **Rollout.** Complete feature enrollment first and rehearse a member update with the delegated administrator.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_guardduty.html)
