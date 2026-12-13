---
schema_version: 1
id: aws/block-public-s3-acls
slug: aws/block-public-s3-acls
title: Block public canned S3 bucket ACLs
provider: aws
target: scp
category: data
confidence: Partial
severity: high
byte_cost: 195
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: s3.amazonaws.com
    names:
      - PutBucketAcl
      - CreateBucket
parameters: {}
known_footguns:
  - Website deployment scripts and legacy log distribution tools can send public-read. Explicit ACL grant headers and object ACLs need separate controls.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Block public canned S3 bucket ACLs

Denies bucket creation and ACL updates that specify a public canned ACL.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "s3:PutBucketAcl",
    "s3:CreateBucket"
  ],
  "Resource": "arn:aws:s3:::*",
  "Condition": {
    "StringEquals": {
      "s3:x-amz-acl": [
        "public-read",
        "public-read-write",
        "authenticated-read"
      ]
    }
  }
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 's3.amazonaws.com'
AND (eventName IN ('PutBucketAcl', 'CreateBucket') AND regexp_like(requestParameters, '"x-amz-acl"[ ]*:[ ]*"(public-read|public-read-write|authenticated-read)"'))
```

## Rollout Playbook

- **Telemetry.** The matcher checks the canned ACL header when the request record carries it. Truncated or differently encoded CloudTrail records may omit this value.
- **Affected workloads.** Website deployment scripts and legacy log distribution tools can send public-read. Explicit ACL grant headers and object ACLs need separate controls.
- **Rollout.** Migrate public content delivery to a private bucket and test the upload path with bucket-owner-enforced ownership.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html)
