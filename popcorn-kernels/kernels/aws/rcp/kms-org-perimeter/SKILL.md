---
schema_version: 1
id: aws/kms-org-perimeter
slug: aws/kms-org-perimeter
title: Restrict KMS resources to organization principals
provider: aws
target: rcp
category: data
confidence: Partial
severity: high
byte_cost: 195
telemetry:
  management_events: all
  global_events: false
  data_events: []
prefilter:
  - source: kms.amazonaws.com
    names:
      - '*'
parameters:
  org_id:
    type: aws_org_id
    required: true
    description: Organization whose principals may access member resources
    example: o-0123456789
known_footguns:
  - External disaster recovery accounts, vendor-managed encryption and cross-organization grants may require access.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Restrict KMS resources to organization principals

Denies external principals access to KMS operations on member-account resources, while allowing direct AWS service principals through this guard.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "kms:*",
  "Resource": "*",
  "Condition": {
    "StringNotEquals": {
      "aws:PrincipalOrgID": "{{ params.org_id }}"
    },
    "BoolIfExists": {
      "aws:PrincipalIsAWSService": "false"
    }
  },
  "Principal": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'kms.amazonaws.com'
AND eventName != 'RetireGrant'
AND (COALESCE(userIdentity.type, '') != 'AWSService' AND (userIdentity.accountId IS NULL OR userIdentity.accountId != recipientAccountId))
```

## Rollout Playbook

- **Telemetry.** A cross-account call can originate inside the same organization. The matcher returns candidates because CloudTrail lacks the historical aws:PrincipalOrgID request context.
- **AWS scope.** KMS resource control policies apply to customer managed keys. AWS managed keys and the RetireGrant operation are exempt. Verify key ownership for each candidate.
- **Affected workloads.** External disaster recovery accounts, vendor-managed encryption and cross-organization grants may require access.
- **Rollout.** Inventory external grants and test decrypt in the restore account. Review both read and write KMS trail coverage.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html#rcp-resources-not-restricted)
