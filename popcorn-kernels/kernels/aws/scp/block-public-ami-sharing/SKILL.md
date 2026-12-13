---
schema_version: 1
id: aws/block-public-ami-sharing
slug: aws/block-public-ami-sharing
title: Preserve AMI block public access
provider: aws
target: scp
category: compute
confidence: Exact
severity: high
byte_cost: 77
telemetry:
  management_events: write
  global_events: false
  data_events: []
prefilter:
  - source: ec2.amazonaws.com
    names:
      - DisableImageBlockPublicAccess
parameters: {}
known_footguns:
  - Commercial AMI publishing accounts need a separately approved image distribution process. Already-public AMIs require an inventory.
compliance_mappings:
  - NIST-800-53-CM-6
---

# Preserve AMI block public access

Prevents disabling the regional setting that blocks new public AMI sharing. Enable that setting in every target Region before deployment.

## Policy Statement

```json policy
{
  "Effect": "Deny",
  "Action": "ec2:DisableImageBlockPublicAccess",
  "Resource": "*"
}
```

## Dry-Run Matcher

```sql matcher
errorCode IS NULL
AND eventSource = 'ec2.amazonaws.com'
AND (eventName IN ('DisableImageBlockPublicAccess'))
```

## Rollout Playbook

- **Telemetry.** Successful calls to the listed APIs are visible in management events. Check that the trail covered the target accounts and Regions for the whole window.
- **Affected workloads.** Commercial AMI publishing accounts need a separately approved image distribution process. Already-public AMIs require an inventory.
- **Rollout.** Verify the regional block-public-access setting first. Test a private share to a partner account and review existing public AMIs.
- **Reference.** [AWS documentation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/manage-block-public-access-for-amis.html)
