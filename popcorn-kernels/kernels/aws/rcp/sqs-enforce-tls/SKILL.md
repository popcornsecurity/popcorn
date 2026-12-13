---
schema_version: 1
id: aws/sqs-enforce-tls
slug: aws/sqs-enforce-tls
title: Require encrypted transport to SQS
provider: aws
target: rcp
category: data
confidence: Static
severity: high
byte_cost: 171
telemetry:
  management_events: none
  global_events: false
  data_events: []
prefilter:
  - source: sqs.amazonaws.com
    names:
      - '*'
parameters: {}
known_footguns:
  - Queue consumers in appliances or older SDK integrations may use HTTP endpoints. The static rating requires an explicit client review.
compliance_mappings:
  - NIST-800-53-AC-3
---

# Require encrypted transport to SQS

Denies non-TLS requests against member SQS resources, with an exception for direct AWS service principals.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "sqs:*",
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

## Rollout Playbook

- **Telemetry.** SQS data-plane message operations (`SendMessage`, `ReceiveMessage`) are not logged in CloudTrail management events. Popcorn marks this Kernel `Static` so zero CloudTrail hits are never misinterpreted as safe.
- **Affected workloads.** Queue consumers in appliances or older SDK integrations may use HTTP endpoints. The static rating requires an explicit client review.
- **Rollout.** Inventory producers, consumers and dead-letter workflows. Verify the endpoint scheme (`https://`) in each deployed client.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/list_sqs.html)
