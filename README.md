# `kaiverse-io/.github`

Organization-wide GitHub community health files, security policy, governance-as-code, and customer-first Issue/PR templates inherited by all repositories in `kaiverse-io` (unless overridden locally).

## Included Defaults
- `SECURITY.md` — Org-wide vulnerability reporting policy and Kaiverse threat scope.
- `CODEOWNERS` — Default code ownership for `kaiverse-io/.github`.
- `.github/ISSUE_TEMPLATE/feature_discovery.yml` — Feature & customer-discovery issue form (persona, assumption ID, evidence tier, success/kill signal).
- `.github/ISSUE_TEMPLATE/bug_report.yml` — Reproducible bug report (`T1` observed evidence).
- `.github/PULL_REQUEST_TEMPLATE.md` — Concise customer/outcome & `just verify` checklist.
- `renovate-preset.json` — Shared Renovate baseline for pinned actions and dependencies.

## Governance-as-Code
- `governance/org-policy.json` — Canonical declarative policy for all 13 `kaiverse-io` repositories (merge settings, Actions permissions, Dependabot/secret scanning, 3-ruleset architecture, and required status checks).
- `scripts/sync_org_protection.py` — Pure stdlib Python 3 tool (`--check`, `--apply`, `--dry-run`, `--repo`) to audit and converge repository protection via `gh api`.
- `docs/org-governance.md` — Architecture reference, `adlc-gate` exclusion rationale, usage guide, and remaining `admin:org` UI checklist.
