# Contributing to Popcorn

For a security issue, [report it privately](SECURITY.md). For a bug or feature, [open an issue](https://github.com/popcornsecurity/popcorn/issues) with a small example, the version, and what you expected to happen. Use synthetic events and placeholder accounts. Leave credentials, real logs, plans, state and internal infrastructure details out of issues and commits.

## Local checks

Fork the repository and create a branch from `main`. Install Go 1.27.5 or later and a native C/C++ compiler for DuckDB. Run these checks from the repository root. They use local fixtures and require no AWS account.

```sh
go mod verify
go mod tidy -diff
go vet ./...
go test ./...
go run ./cmd/popcorn kernels test
```

Format changed Go files with `gofmt`. For plugin changes, also follow the [plugin packaging and integration steps](README.md#development-and-ci).

## Contribute a Kernel

Start with [a Kernel and its fixtures](popcorn-kernels/kernels/aws/scp/block-default-vpc-creation/). Each directory under `popcorn-kernels/kernels/aws/{scp,rcp}/` contains two files.

1. In `SKILL.md`, set a unique `aws/<slug>` ID and slug. Declare the target, telemetry, prefilter, parameters, confidence and known failure modes. Include a fenced `json policy` block with a Deny statement. Measure `byte_cost` on the minified UTF-8 policy before substituting parameters.
2. For simulated rules, include a fenced `sql matcher` predicate. Match successful calls only. The prefilter must retain every positive fixture. Use **Exact** when covered events contain the required evaluation context and **Partial** when defaults, tags or other context can change the result. Use **Static** for manual checks that cannot be simulated and omit the matcher.
3. Add a **Rollout Playbook** section with affected workloads, rollout steps, evidence gaps and a link to the relevant AWS documentation.
4. In `tests.yaml`, include at least five synthetic cases for a simulated rule, with two matches, two non-matches and a previously denied event that must not match. Include at least one non-matching verification case for a static rule.
5. Update the appropriate [pack manifests](popcorn-kernels/packs/) and any affected catalog counts in tests. Run the local checks above. The CLI embeds the catalog at build time, so rebuild after edits.

## Open a pull request

Send a focused change against `main`. Describe the use case, the checks you ran and any remaining limitations. For policy changes, explain who could be affected, what the logs can prove and how to roll out safely. If you would like a public byline in the [Kernel catalog](https://www.popcornsecurity.org/kernels/), include the display name and optional public profile links you wish to use.
