---
schema_version: 1
id: aws/block-public-rds-snapshots
slug: aws/block-public-rds-snapshots
title: Freeze RDS snapshot sharing attributes
provider: aws
target: scp
category: data
confidence: Exact
severity: high
byte_cost: 114
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: rds.amazonaws.com
    names:
      - ModifyDBSnapshotAttribute
      - ModifyDBClusterSnapshotAttribute
parameters: {}
known_footguns:
  - Named-account sharing, removing grants and external recovery workflows use the same permissions.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Freeze RDS snapshot sharing attributes

Denies changes to the sharing attributes of DB and DB cluster snapshots. RDS exposes no IAM condition to distinguish a public grant from other recipients.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "rds:ModifyDBSnapshotAttribute",
    "rds:ModifyDBClusterSnapshotAttribute"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'rds.amazonaws.com'
AND (eventName IN ('ModifyDBSnapshotAttribute', 'ModifyDBClusterSnapshotAttribute'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Named-account sharing, removing grants and external recovery workflows use the same permissions.
- **Rollout.** Remove any existing public grants first. Inventory cross-account backup copies and narrow deployment to accounts that can freeze all snapshot sharing.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_rds.html)
