# Contributing to Kaiverse

Thank you for contributing to **Kaiverse** (`kaiverse-io`). Unless a repository defines its own `CONTRIBUTING.md`, these organization-wide conventions apply.

## Pull Requests & Commit Conventions

- **PR-only workflow:** Direct pushes to the default branch (`main`, or `master` where configured) are blocked by rulesets. Open a pull request from a short-lived feature branch.
- **Conventional Commits:** Prefix commit messages and PR titles with `feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, or `test:` (with optional scope, e.g. `feat(api): ...`).
- **Linear history:** Merges use squash or rebase (`allow_merge_commit: false`) and require all review threads to be resolved.
- **No AI attribution trailers:** Do **not** include `Co-authored-by:` or `Co-Authored-By:` trailers in commit messages.
- **Never skip gates:** Do not bypass pre-commit hooks (`--no-verify`) or weaken CI/security checks.

## Product, Evidence & Safety Contracts

Repositories governed by Kaiverse standards enforce two core contracts:

- **`OUTCOMES.md` & Customer Gate:** `feat:` pull requests must include a filled `## Customer & Outcome` section referencing the target persona and KPI/guardrail (or explicit `N/A` for internal hygiene). Keep user-facing documentation (`docs/`, `ARCHITECTURE.md`, `llms.txt`) in sync with shipped behavior.
- **`CONSTITUTION.md` Evidence Tiers:** Distinguish `observed` (direct run, test, or trace), `inferred` (logs or code review), `hypothesis` (untested assumption), and `unknown`—never fabricate results or relax safety/spend/approval gates.

## Verification & Agent Review

- Run the repository's fast targeted checks during iteration (e.g., `just test-fast`, `uv run ruff check`) and ensure full verification (`just verify` or remote CI) passes on the final `HEAD` commit before merge.
- **Blind Witness review:** Agent-authored pull requests require an independent human or blind-witness review against the exact `HEAD` commit SHA, verifying that gates were not weakened and spend/trust boundaries remain intact.

## Dependency & CI Updates

Kaiverse splits automated dependency hygiene into two non-overlapping tools:

- **Dependabot:** Immediate security alerts and CVE vulnerability updates.
- **Renovate (`renovate-preset.json`):** Scheduled weekly version updates (with a minimum release age) and SHA digest pinning for GitHub Actions.

## Security

**Never report security vulnerabilities in public issues or pull requests.** Follow [SECURITY.md](SECURITY.md) to submit a private GitHub Security Advisory.
