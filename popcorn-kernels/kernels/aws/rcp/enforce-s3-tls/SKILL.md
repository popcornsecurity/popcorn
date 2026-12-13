---
schema_version: 1
id: aws/enforce-s3-tls
slug: aws/enforce-s3-tls
title: Require encrypted transport to S3
provider: aws
target: rcp
category: data
confidence: Partial
severity: high
byte_cost: 170
telemetry:
  management_events: all
  global_events: false
  data_events:
    - s3:Object
prefilter:
  - source: s3.amazonaws.com
    names:
      - '*'
parameters: {}
known_footguns:
  - Legacy object clients using plain HTTP will lose access. AWS service integrations can redact network context.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Require encrypted transport to S3

Denies non-TLS S3 requests to member-account resources while excluding direct AWS service principals.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "s3:*",
  "Resource": "*",
  "Condition": {
    "Bool": {
      "aws:SecureTransport": "false"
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
AND (COALESCE(userIdentity.type, '') != 'AWSService' AND json_extract_scalar(tlsDetails, '$.tlsVersion') IS NULL AND json_extract_scalar(additionalEventData, '$.TLSVersion') IS NULL)
```

## Rollout Playbook

- **Telemetry.** Missing TLS details are a review signal only. Some signed calls and service-integrated clients omit transport metadata. Check client configuration and service access logs.
- **Affected workloads.** Legacy object clients using plain HTTP will lose access. AWS service integrations can redact network context.
- **Rollout.** Inspect S3 server access logs for protocol and test replication and log delivery in a canary bucket.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html)
