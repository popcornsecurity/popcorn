---
schema_version: 1
id: aws/block-internet-gateway-creation
slug: aws/block-internet-gateway-creation
title: Keep internet gateways out of private OUs
provider: aws
target: scp
category: network
confidence: Exact
severity: high
byte_cost: 99
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: ec2.amazonaws.com
    names:
      - CreateInternetGateway
      - AttachInternetGateway
parameters: {}
known_footguns:
  - Public ingress, NAT gateway egress and shared development VPC provisioning can depend on an internet gateway.
compliance_mappings:
  - NIST-800-53-SC-7
---

# Keep internet gateways out of private OUs

Denies creation and attachment of internet gateways in isolated accounts.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": [
    "ec2:CreateInternetGateway",
    "ec2:AttachInternetGateway"
  ],
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'ec2.amazonaws.com'
AND (eventName IN ('CreateInternetGateway', 'AttachInternetGateway'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Public ingress, NAT gateway egress and shared development VPC provisioning can depend on an internet gateway.
- **Rollout.** Target a private OU and verify its managed egress path first.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)
