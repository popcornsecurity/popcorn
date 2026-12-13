---
schema_version: 1
id: aws/block-leave-organization
slug: aws/block-leave-organization
title: Keep member accounts in the organization
provider: aws
target: scp
category: governance
confidence: Exact
severity: high
byte_cost: 75
telemetry:
  management_events: write
  global_events: true
  data_events: []
prefilter:
  - source: organizations.amazonaws.com
    names:
      - LeaveOrganization
parameters: {}
known_footguns:
  - Account divestiture and migration runbooks must deliberately lift this guard.
compliance_mappings:
  - NIST-800-53-CM-5
---

# Keep member accounts in the organization

Denies a member account request to leave its organization.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "organizations:LeaveOrganization",
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'organizations.amazonaws.com'
AND (eventName IN ('LeaveOrganization'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Account divestiture and migration runbooks must deliberately lift this guard.
- **Rollout.** Test in a member OU and record the owner responsible for approving account transfers.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_organizations.html)
