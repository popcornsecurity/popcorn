---
schema_version: 1
id: aws/block-unencrypted-ebs-volumes
slug: aws/block-unencrypted-ebs-volumes
title: Require EBS volume encryption
provider: aws
target: scp
category: compute
confidence: Partial
severity: high
byte_cost: 151
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: ec2.amazonaws.com
    names:
      - CreateVolume
      - RunInstances
parameters: {}
known_footguns:
  - Snapshot inheritance, launch templates and default encryption can supply an encryption state absent from a request.
compliance_mappings:
  - NIST-800-53-CM-6
---

# Require EBS volume encryption

Denies creation of unencrypted volume resources, including volumes created with an EC2 launch.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "ec2:CreateVolume",
    "ec2:RunInstances"
  ],
  "Resource": "arn:aws:ec2:*:*:volume/*",
  "Condition": {
    "Bool": {
      "ec2:Encrypted": "false"
    }
  }
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'ec2.amazonaws.com'
AND ((eventName = 'CreateVolume' AND COALESCE(json_extract_scalar(requestParameters, '$.encrypted'), 'false') != 'true')
OR (eventName = 'RunInstances' AND (regexp_like(requestParameters, '"encrypted"[ ]*:[ ]*(false|"false")') OR NOT regexp_like(COALESCE(requestParameters, '{}'), '"encrypted"[ ]*:'))))
```

## Rollout Playbook

- **Telemetry.** Explicit false and missing encryption settings are candidates. Defaults and multiple mapped volumes require inspection of effective EC2 settings.
- **Affected workloads.** Snapshot inheritance, launch templates and default encryption can supply an encryption state absent from a request.
- **Rollout.** Enable default EBS encryption and launch from each supported AMI. Confirm encryption on every attached data volume.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)
