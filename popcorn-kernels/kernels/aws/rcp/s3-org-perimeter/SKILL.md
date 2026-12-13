---
schema_version: 1
id: aws/s3-org-perimeter
slug: aws/s3-org-perimeter
title: Restrict S3 resources to organization principals
provider: aws
target: rcp
category: data
confidence: Partial
severity: high
byte_cost: 194
telemetry:
  management_events: all
  global_events: false
  data_events:
    - s3:Object
prefilter:
  - source: s3.amazonaws.com
    names:
      - '*'
parameters:
  org_id:
    type: aws_org_id
    required: true
    description: Organization whose principals may access member resources
    example: o-0123456789
known_footguns:
  - Public distribution, outside vendors, third-party backup roles and external analytics jobs can lose access.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Restrict S3 resources to organization principals

Denies S3 access to member resources from principals outside the configured AWS organization, with an exception for direct AWS service principals.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "s3:*",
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
AND eventSource = 's3.amazonaws.com'
AND (COALESCE(userIdentity.type, '') != 'AWSService' AND (userIdentity.accountId IS NULL OR userIdentity.accountId != recipientAccountId))
```

## Rollout Playbook

- **Telemetry.** A cross-account call can originate inside the same organization. The matcher returns candidates because CloudTrail lacks the historical aws:PrincipalOrgID request context.
- **Affected workloads.** Public distribution, outside vendors, third-party backup roles and external analytics jobs can lose access.
- **Rollout.** Confirm organization membership for each cross-account caller. Exercise vendor exports and service delivery in a test bucket.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html)
