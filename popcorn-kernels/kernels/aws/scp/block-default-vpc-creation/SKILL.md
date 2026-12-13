---
schema_version: 1
id: aws/block-default-vpc-creation
slug: aws/block-default-vpc-creation
title: Block default VPC and subnet creation
provider: aws
target: scp
category: network
confidence: Exact
severity: high
byte_cost: 92
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: ec2.amazonaws.com
    names:
      - CreateDefaultVpc
      - CreateDefaultSubnet
parameters: {}
known_footguns:
  - Account bootstrap and sandbox reset scripts may recreate the regional default VPC.
compliance_mappings:
  - NIST-800-53-SC-7
---

# Block default VPC and subnet creation

Prevents recreation of default VPCs and default subnets.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "ec2:CreateDefaultVpc",
    "ec2:CreateDefaultSubnet"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'ec2.amazonaws.com'
AND (eventName IN ('CreateDefaultVpc', 'CreateDefaultSubnet'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Account bootstrap and sandbox reset scripts may recreate the regional default VPC.
- **Rollout.** Provision explicit VPC networking in account baselines before enabling this guard.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)
