---
schema_version: 1
id: aws/block-public-ebs-snapshots
slug: aws/block-public-ebs-snapshots
title: Prevent public EBS snapshot grants
provider: aws
target: scp
category: compute
confidence: Partial
severity: high
byte_cost: 228
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: ec2.amazonaws.com
    names:
      - ModifySnapshotAttribute
      - DisableEbsEncryptionByDefault
parameters: {}
known_footguns:
  - Changing a snapshot sharing permission and changing default encryption affect separate backup workflows.
compliance_mappings:
  - NIST-800-53-CM-6
---

# Prevent public EBS snapshot grants

Denies public EBS snapshot grants and disabling default EBS encryption.

## Policy Statement

```json policy
[
  {
    "Effect": "Deny",
    "Action": "ec2:ModifySnapshotAttribute",
    "Resource": "arn:aws:ec2:*::snapshot/*",
    "Condition": {
      "StringEquals": {
        "ec2:Add/group": "all"
      }
    }
  },
  {
    "Effect": "Deny",
    "Action": "ec2:DisableEbsEncryptionByDefault",
    "Resource": "*"
  }
]
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'ec2.amazonaws.com'
AND (eventName = 'DisableEbsEncryptionByDefault'
OR (eventName = 'ModifySnapshotAttribute' AND (
    regexp_like(requestParameters, '"add"[ ]*:[ ]*(\[|\{)[^}]*"group"[ ]*:[ ]*"all"')
    OR (json_extract_scalar(requestParameters, '$.operationType') = 'add' AND regexp_like(requestParameters, '"(userGroup|group)"[ ]*:[ ]*"all"')))))
```

## Rollout Playbook

- **Telemetry.** EC2 records more than one shape for permissions. The matcher catches recognized public group additions and default-encryption toggles. Review other request encodings separately.
- **Affected workloads.** Changing a snapshot sharing permission and changing default encryption affect separate backup workflows.
- **Rollout.** Check snapshot copy jobs and encryption defaults in each Region. Test a grant to a specific partner account.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)
