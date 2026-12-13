# Get started with Popcorn

Keep this folder in a location you trust. It contains a native build for the platform named on the archive. No separate Popcorn installation, Go, or manual MCP registration is needed.

On macOS, open **Install in Claude Code.app** or **Install in Codex.app** and confirm the local installation. Choose **Copy first prompt** to try the demo. The helpers use your installed client executable. If your organization restricts local software, have an administrator review the package. On Linux, run `sh install.sh claude` or `sh install.sh codex`. Alternatively use your client's local marketplace support with this folder as the marketplace root and select Popcorn. Enable only one copy of Popcorn per assistant.

With the local marketplace already added to Claude Code, you can also use `/plugin install popcorn@popcorn-local`.

Open a fresh **local** conversation and ask one of the following.

- Show me the Popcorn demo without AWS.
- What can we prevent in Sandbox? Check with me before reading AWS.
- Review this Terraform change for AWS guardrails and potential disruptions.

The plugin includes the engine, rules, two skills and a local MCP server. Installation never reads AWS. The demo uses synthetic events. The first live assessment requires your local AWS identity and an approved target. Selected IDs and findings can reach your assistant. Never paste credentials. Popcorn leaves Terraform deployment to your pipeline. History and scheduling are optional.

To remove, disable any scheduled job first. Then uninstall Popcorn and remove the popcorn-local marketplace in your client. If you chose to save aggregate history, delete the Popcorn history folder separately.

[Source and Kernels](https://github.com/popcornsecurity/popcorn) · [Releases and checksums](https://github.com/popcornsecurity/popcorn/releases) · [Setup guide](https://www.popcornsecurity.org/docs/)
