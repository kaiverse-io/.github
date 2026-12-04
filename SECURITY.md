# Security Policy

This document defines the organization-wide security policy for **Kaiverse** (`kaiverse-io`) repositories. Unless a repository defines its own `SECURITY.md`, this policy applies across all public and private repositories in the organization.

## Supported Versions

Security fixes are maintained for the active default branch (`main`, or `master` where configured) and the latest released tag on repositories that publish versioned releases. Older tags and unmaintained feature branches do not receive backports.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report vulnerabilities privately using GitHub Security Advisories on the affected repository:

- `https://github.com/kaiverse-io/<repo>/security/advisories/new`

If you do not have access to open a security advisory on a private repository, contact the repository maintainer (`@km2411`) directly through a private channel with:

1. Affected repository, branch/tag, and file or component path.
2. Clear reproduction steps or a minimal proof of concept.
3. Impact assessment (for example, credential exposure, unauthorized tool execution, or spend bypass).

We aim to acknowledge reports within 3 business days and coordinate remediation and disclosure once a fix is verified.

## Threat Scope

Kaiverse builds autonomous digital employees, media-generation pipelines, and marketing/operations automation. Security reports and internal controls prioritize the following threat surfaces:

- **Autonomous Agent Execution Boundaries:** Bypassing sandbox constraints, prompt-injection escalation that alters agent instructions or repository gates (`AGENTS.md`, `CONSTITUTION.md`, `.github/workflows/`, `CODEOWNERS`), or unapproved lateral movement across repositories and host environments.
- **Credential, OAuth, and API Key Hygiene:** Exposure of long-lived tokens (`GH_TOKEN`, cloud service-account keys, OAuth credentials, `.env` secrets, private keys) in source trees, CI logs, or untrusted subprocess environments.
- **MCP and Tool Execution Isolation:** Unauthorized MCP server additions (`.mcp.json`), SSRF, path traversal, or command/shell injection in tool wrappers and external integrations.
- **Human-Gated Ad Spend, Render, and External Side-Effect Controls:** Bypassing human-in-the-loop approvals, budget caps, or spend guards for advertising platforms, cloud billing, external publishing, or high-cost media renders.
- **Dependency and CI Supply Chain:** Unpinned GitHub Actions, compromised package dependencies, weakened CI/security gates, or unreviewed changes to workflow permissions.

Do not run destructive tests against live customer data, production cloud accounts, or external advertising/billing APIs when validating a finding.
