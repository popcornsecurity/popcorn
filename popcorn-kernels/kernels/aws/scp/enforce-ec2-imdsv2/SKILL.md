---
schema_version: 1
id: aws/enforce-ec2-imdsv2
slug: aws/enforce-ec2-imdsv2
title: Require IMDSv2 on EC2 launches
provider: aws
target: scp
category: compute
confidence: Partial
severity: high
byte_cost: 155
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: ec2.amazonaws.com
    names:
      - RunInstances
parameters: {}
known_footguns:
  - Launch templates, AMI settings and regional account defaults can supply metadata settings omitted from the request.
compliance_mappings:
  - NIST-800-53-CM-6
---

# Require IMDSv2 on EC2 launches

Requires EC2 launches to satisfy the IMDSv2 token requirement for the instance resource.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "ec2:RunInstances",
  "Resource": "arn:aws:ec2:*:*:instance/*",
  "Condition": {
    "StringNotEquals": {
      "ec2:MetadataHttpTokens": "required"
    }
  }
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'ec2.amazonaws.com'
AND (eventName = 'RunInstances' AND COALESCE(json_extract_scalar(requestParameters, '$.metadataOptions.httpTokens'), 'optional') != 'required')
```

## Rollout Playbook

- **Telemetry.** Explicit token settings are observable. Missing request parameters may be resolved by AMI, launch-template or account defaults and are returned for review.
- **Affected workloads.** Launch templates, AMI settings and regional account defaults can supply metadata settings omitted from the request.
- **Rollout.** Set HttpTokens to required in affected launch templates, rebuild a canary instance and verify the effective metadata options.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)
