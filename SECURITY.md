# Security policy

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/popcornsecurity/popcorn/security/advisories/new). Please keep vulnerability details out of public issues, pull requests and discussions.

Include the Popcorn version or commit, operating system, affected component, expected and observed behavior, and a minimal example using synthetic data. Remove credentials, real account and organization IDs, logs, profile names, internal paths, Terraform state and customer details.

## Running Popcorn

- Use the latest release. Verify the checksum of a downloaded package and review the source before building. The macOS package is ad hoc signed and has not been notarized.
- Treat a custom catalog as executable code. Its matchers run SQL. Review catalogs, workspace files, paths and AWS profiles before using them, especially in a checkout from someone else.
- Use temporary credentials and grant only the reads needed for the intended scope. Restrict access to Athena result locations. Review any query costs and retention settings.
- Keep MCP on local stdio. Host permissions and tool approvals control access. Results shared with the assistant can include cloud identifiers and sensitive findings. Protect local history and scheduled jobs accordingly.
- Review every generated policy, exception, account target, recovery role and Terraform plan before deploying. Historical observations cannot guarantee future behavior or complete log coverage.
