# Popcorn Kernels

A Kernel pairs an AWS Organizations policy with its telemetry requirements, a confidence rating, a rollout playbook and synthetic test cases. Simulated Kernels also include the CloudTrail SQL predicate. Popcorn embeds the catalog in the CLI and plugin at build time.

- [Service control policies](kernels/aws/scp/) limit what principals in member accounts can do.
- [Resource control policies](kernels/aws/rcp/) limit access to supported resources.
- [Packs](packs/) group related Kernels. Start with [Day-1 Quick Wins](packs/day-1-quick-wins.yaml) or review the [AWS Top 25](packs/aws-top-25.yaml).
- [Example definition](kernels/aws/scp/block-default-vpc-creation/SKILL.md) and [test fixtures](kernels/aws/scp/block-default-vpc-creation/tests.yaml)

From the repository root, inspect one rule or run the full fixture suite without connecting to AWS.

```sh
go run ./cmd/popcorn kernels show aws/block-default-vpc-creation
go run ./cmd/popcorn kernels test
```

See the [Kernel contribution guide](../CONTRIBUTING.md#contribute-a-kernel) for format and confidence criteria. Browse the [published catalog](https://www.popcornsecurity.org/kernels/) for rollout notes and commands.
