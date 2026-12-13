---
schema_version: 1
id: aws/block-ec2-imdsv1-downgrade
slug: aws/block-ec2-imdsv1-downgrade
title: Prevent IMDSv1 re-enablement
provider: aws
target: scp
category: compute
confidence: Exact
severity: high
byte_cost: 169
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: ec2.amazonaws.com
    names:
      - ModifyInstanceMetadataOptions
parameters: {}
known_footguns:
  - Legacy automation that restores HttpTokens to optional after a test will fail.
compliance_mappings:
  - NIST-800-53-CM-6
---

# Prevent IMDSv1 re-enablement

Denies explicit changes that make instance metadata tokens optional.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "ec2:ModifyInstanceMetadataOptions",
  "Resource": "arn:aws:ec2:*:*:instance/*",
  "Condition": {
    "StringEquals": {
      "ec2:MetadataHttpTokens": "optional"
    }
  }
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'ec2.amazonaws.com'
AND (eventName = 'ModifyInstanceMetadataOptions' AND json_extract_scalar(requestParameters, '$.httpTokens') = 'optional')
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Legacy automation that restores HttpTokens to optional after a test will fail.
- **Rollout.** Check configuration agent updates and test an HttpPutResponseHopLimit-only change on a canary.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)
