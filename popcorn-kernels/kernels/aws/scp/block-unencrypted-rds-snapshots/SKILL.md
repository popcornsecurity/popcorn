---
schema_version: 1
id: aws/block-unencrypted-rds-snapshots
slug: aws/block-unencrypted-rds-snapshots
title: Require encrypted RDS snapshot sources
provider: aws
target: scp
category: data
confidence: Partial
severity: high
byte_cost: 191
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: rds.amazonaws.com
    names:
      - CreateDBInstance
      - CreateDBCluster
parameters: {}
known_footguns:
  - Snapshot copy encryption depends on source and KMS context. CopyDBSnapshot lacks the StorageEncrypted request condition and is outside this rule.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Require encrypted RDS snapshot sources

Requires encryption on newly created RDS database and cluster resources so their snapshots inherit encryption.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "rds:CreateDBInstance",
    "rds:CreateDBCluster"
  ],
  "Resource": [
    "arn:aws:rds:*:*:db:*",
    "arn:aws:rds:*:*:cluster:*"
  ],
  "Condition": {
    "Bool": {
      "rds:StorageEncrypted": "false"
    }
  }
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'rds.amazonaws.com'
AND (eventName IN ('CreateDBInstance', 'CreateDBCluster') AND COALESCE(json_extract_scalar(requestParameters, '$.storageEncrypted'), 'false') != 'true')
```

## Rollout Playbook

- **Telemetry.** Omitted flags can inherit encryption from a cluster, engine default or source. Review the effective settings for each candidate.
- **Affected workloads.** Snapshot copy encryption depends on source and KMS context. CopyDBSnapshot lacks the StorageEncrypted request condition and is outside this rule.
- **Rollout.** Inventory existing unencrypted snapshots. Exercise cluster creation with the production KMS permissions and test cross-account restore.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_rds.html)
