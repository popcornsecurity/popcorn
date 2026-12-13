<p align="center">
  <a href="https://github.com/popcornsecurity"><img src="https://raw.githubusercontent.com/popcornsecurity/.github/main/profile/popcorn.png" alt="Popcorn Security" width="104"></a>
</p>

# Popcorn

**See which AWS requests a proposed guardrail would have blocked.** Popcorn checks historical CloudTrail activity and generates Terraform for review. Run it locally from the CLI, Claude Code or Codex. Your deployment pipeline decides when to apply the policies.

[Setup guide](https://www.popcornsecurity.org/docs/#quickstart) · [Downloads](https://github.com/popcornsecurity/popcorn/releases/latest) · [Browse Kernels](https://www.popcornsecurity.org/kernels/) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache 2.0](LICENSE)

## Try it without AWS

With Go 1.27.5 or later and a native C/C++ compiler, build the CLI and run two checks against synthetic events in a temporary workspace.

```sh
git clone https://github.com/popcornsecurity/popcorn.git
cd popcorn
go build -o popcorn ./cmd/popcorn
cli="$PWD/popcorn"
(
  set -e
  cd "$(mktemp -d)"
  "$cli" init --demo
  "$cli" dry-run aws/block-default-vpc-creation aws/block-leave-organization
)
```

| Guardrail | Demo result | What happened |
| --- | --- | --- |
| [Block default VPC creation](popcorn-kernels/kernels/aws/scp/block-default-vpc-creation/SKILL.md) | `IMPACTED` | The `network-ci` role called `CreateDefaultVpc` once. |
| [Block leaving the organization](popcorn-kernels/kernels/aws/scp/block-leave-organization/SKILL.md) | `NO_IMPACT_OBSERVED` | No matching request appeared in the covered window. |

A [Kernel](popcorn-kernels/) contains the policy, confidence rating, rollout notes and tests for one guardrail. The embedded catalog includes 25 AWS service control policies (SCPs), four preview resource control policies (RCPs) and [six starter packs](popcorn-kernels/packs/). Run `./popcorn kernels list` to explore them.

## Install in Claude Code or Codex

On an Apple silicon Mac, download the [plugin ZIP and SHA-256 file](https://github.com/popcornsecurity/popcorn/releases/latest) and verify the checksum before extracting. This build is ad hoc signed and has not been notarized. For an Intel Mac or Linux, [build a local package](#development-and-ci). Unzip it somewhere you trust and keep that folder in place. It includes the local engine, policy catalog, synthetic events, MCP server settings and assistant skills.

1. On macOS, open **Install in Claude Code.app** or **Install in Codex.app**. Confirm the local installation and choose **Copy first prompt**. The helper uses the installed client executable. See the [installation guide](packaging/INSTALL.md) for Linux and the local marketplace option.
2. Start a fresh local conversation. If you already registered a standalone Popcorn server, disable the duplicate before starting.
3. Ask **“Show me a Popcorn demo without AWS.”**

The demo runs four checks against synthetic CloudTrail events. Three have no observed impact. The fourth catches `network-ci` creating a default VPC. Ask **“Why would this break provisioning? What could we introduce first?”** The assistant can investigate the sample and rank candidates from the same scan. No credentials, checkout, workspace files or deployment are needed.

## Start with your own question

Skip the demo whenever you like. Ask for help getting started or go straight to a task.

- **Discover** — “What could we prevent in Sandbox? Ask before connecting to AWS.”
- **Investigate** — “Our ticket calls for IMDSv2. Which workloads would need to change?”
- **Review** — “Read this Terraform diff. Which restrictions can you test against CloudTrail?”
- **Work offline** — “Check this local CloudTrail export for these member accounts.”
- **Resume** — “What changed since the last review? Are any exceptions nearing expiry?”

The assistant can also suggest one relevant preventive control after fixing a recurring AWS issue. Suggestions depend on the host selecting the skill. Popcorn has no background watcher on your conversations.

## From a question to a change

1. **Choose the evidence.** A new assessment can start with local AWS profile names, an approved export or synthetic data. A selected infrastructure checkout adds existing decisions and waivers. Popcorn can inspect the workspace locally before AWS access. For an export, supply one file and explicit member account IDs. Organization membership and policy capacity remain unverified.
2. **Confirm the scope.** Approve a profile and trail home region for AWS metadata discovery. Popcorn checks identity, organization inventory, policy slots, candidate recovery roles and trail settings. Discovery can suggest a non-production OU by name. Confirm the target and log read separately. Seeing a trail doesn't establish permission to read events or prove historical coverage. Discovery expires after 15 minutes.
3. **Review impact.** The default lookback is 30 days with an exclusive UTC end. Popcorn flags missing parameters, groups affected callers and ranks exact service control policies with sufficient evidence and no observed conflicts. Already selected, deferred, waived or uncertain protections stay out of the suggested batch. Existing attachments and recovery access still need review. For partial matches or arbitrary policy text, ask which conditions the catalog actually models.
4. **Check the workload.** Ask the assistant to trace an affected role in a selected checkout. Popcorn returns candidate files and line numbers. The assistant checks the role binding, owner and behavior before proposing a fix or drafting a handoff. A code change needs validation and a fresh observation window.
5. **Prepare a proposal.** Only when requested, save decisions in `popcorn.yaml` and `waivers/`. Confirm account scope and real emergency roles. An exception requires a principal, target, owner, ticket and duration. Acknowledging an evidence gap leaves the warning visible. Review policy size, slots and recovery assumptions. The assistant uses the host editor to add the generated module and root call, compares their contents with Popcorn's output, runs applicable repository checks and prepares a PR description. Popcorn never applies Terraform.
6. **Verify after deployment.** Ask the assistant to check direct AWS Organizations attachments and policy documents. Possible results are `DEPLOYED`, `NOT_ATTACHED`, `DRIFTED` and `UNKNOWN`. This check covers the expected policies only. Inherited controls and effective access are outside its scope. Removing or expiring a waiver requires regenerating and deploying the policy through your pipeline.

## Privacy and continuity

Never paste credentials into chat. Profile discovery reads local section names. AWS credentials stay with the local SDK. Account IDs, principal names, source locations and findings can reach your assistant. The host controls conversation retention and file permissions. Approval flags communicate the user's decisions to the engine. Keep host approvals and least-privilege AWS permissions in place.

By default a scan stays in the current server session. Ask **“Remember this assessment locally”** during or after a scan to keep aggregate results for future comparisons. Both assistants can use the same history on the same computer. Popcorn retains the last 20 summaries per scope. They contain dates, rule identifiers, coverage status, verdicts and counts. The scope directory uses a digest of inputs including the log source, accounts, parameters and window length. Changed scope starts a separate history. Without a comparable baseline, Popcorn makes no trend claim.

Delete Popcorn's history folder to clear saved summaries. On macOS it is `~/Library/Application Support/popcorn/history`. On Linux it is `$XDG_CONFIG_HOME/popcorn/history`, normally `~/.config/popcorn/history`. Review your repository's saved decisions separately.

### Optional recurring reviews

Ask **“Show me a weekly Popcorn reassessment plan.”** For a live workspace with a rolling window and embedded rules, the assistant can preview a user-level launchd or systemd job. Review its scope, destination, recurring reads, possible charges and local history before approving installation. A preview changes nothing.

Runs are at 09:00 local time daily or on Mondays, with the window ending one hour before the run. An updated independent delivery record is still needed for verified coverage. Credentials can expire. A changed scope requires a new plan. Check results in chat when you return. Jobs neither deploy nor send messages. Ask to disable the job and remove its generated files before moving the engine or uninstalling the plugin.

## Log sources

- **DuckDB** reads a discovered organization trail on S3 with the local AWS SDK credential chain, including SSO. It needs bucket listing, object reads and any required KMS permissions. Set the trail home region for discovery. An existing local export also works. DuckDB can read objects outside the event window before applying the time filter.
- **Athena** is optional. Ask the assistant to use `popcorn_logs` to discover compatible tables and a workgroup results prefix. With limited catalog access, it can save a known database, table, workgroup and approved S3 results URI directly. Saving runs a schema check. Athena queries write results and may incur charges.
- **New Athena setup** is a separate Terraform proposal from `popcorn_prepare_athena`. Review the projected accounts, provider, names, storage, permissions and costs before deployment. Then select the new source with `popcorn_logs`.

## Interpreting results

`IMPACTED` identifies observed unwaived matches. SCP simulations count service-linked roles and management-account principals separately when the event identifies them. Use `include_exempt` to audit those matches. This SCP filter does not apply to RCPs. Partial and static rules still require review.

A quiet account or one recent event cannot establish a month of coverage. Exact rules with zero unwaived hits return `INSUFFICIENT_COVERAGE` when evidence is incomplete. With sufficient evidence they return `NO_IMPACT_OBSERVED` or `WAIVED`. These are historical results. The demo uses a labeled synthetic dataset.

For real logs, supply an independently reconciled delivery record through `logs.coverage_file` and choose a fixed `as_of` covered by that record. Popcorn trusts the supplied record and does not generate or authenticate it. The source must equal the report's `coverage.source_location`. The interval must span the scan, each target account must be present in both the record and the observed data, and management-event coverage must be complete. Popcorn also reserves a 15-minute delivery buffer. AWS delivery times can vary beyond this product setting. Rules needing additional data events require further evidence.

Example of the expected JSON shape for a historical interval

```json
{
  "source": "s3://example-bucket/AWSLogs/o-example/{account}/CloudTrail/*/*/*/*/*.json.gz",
  "from": "2026-01-01T00:00:00Z",
  "through": "2026-02-01T00:00:00Z",
  "accounts": ["111122223333"],
  "all_regions": true,
  "global_services": true,
  "all_management_events": true,
  "delivery_healthy": true
}
```

## Development and CI

Build from source with Go 1.27.5 or later, a native C/C++ toolchain for DuckDB and Python 3. On macOS, install the Xcode Command Line Tools. Build the native marketplace on the intended operating system and architecture. The macOS build uses ad hoc signing by default. Public distribution and notarization are separate release steps.

```sh
python3 scripts/package-plugins.py
```

To install the result, follow the [local marketplace instructions](packaging/INSTALL.md) from the unpacked directory under `dist/`. To contribute, run the [local checks](CONTRIBUTING.md#local-checks). If both client executables are installed, also run the integration test.

```sh
python3 scripts/test-plugins.py "dist/popcorn-$(go env GOOS)-$(go env GOARCH)"
```

The builder emits an unpacked marketplace, a ZIP and a SHA-256 sidecar under `dist/`. The integration test uses temporary client profiles, checks plugin loading and exercises the synthetic conversation over MCP. It makes no model calls or live AWS requests.

### Standalone use

For CI, diagnostics or an existing integration, use `./popcorn --help`. To register a standalone server with a different stdio MCP client, supply the absolute binary path.

```json
{"mcpServers":{"popcorn":{"command":"/absolute/path/to/popcorn","args":["mcp","--plugin"]}}}
```

The server offers the `popcorn` prompt. See the [onboarding skill](skills/setup/SKILL.md) and [full assistant workflow](skills/popcorn/SKILL.md). Legacy `popcorn mcp --config /path/to/popcorn.yaml` retains direct workspace and compilation tools for existing integrations. The [license](LICENSE) is Apache-2.0.
