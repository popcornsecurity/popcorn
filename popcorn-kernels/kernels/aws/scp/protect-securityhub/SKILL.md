---
schema_version: 1
id: aws/protect-securityhub
slug: aws/protect-securityhub
title: Protect Security Hub membership
provider: aws
target: scp
category: logging
confidence: Exact
severity: critical
byte_cost: 159
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: securityhub.amazonaws.com
    names:
      - DisableSecurityHub
      - DisassociateFromAdministratorAccount
      - DeleteInvitations
parameters: {}
known_footguns:
  - Central configuration rollouts and membership cleanup may rely on the protected actions.
compliance_mappings:
  - NIST-800-53-AU-9
---

# Protect Security Hub membership

Keeps Security Hub enabled and protects account associations and invitations.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "securityhub:DisableSecurityHub",
    "securityhub:DisassociateFromAdministratorAccount",
    "securityhub:DeleteInvitations"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'securityhub.amazonaws.com'
AND (eventName IN ('DisableSecurityHub', 'DisassociateFromAdministratorAccount', 'DeleteInvitations'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Central configuration rollouts and membership cleanup may rely on the protected actions.
- **Rollout.** Confirm the delegated administration workflow in a nonproduction OU before deployment.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_securityhub.html)
