# `kaiverse-io/.github`

Organization-wide GitHub community health files, org profile, security policy, reusable CI primitives, governance-as-code, and customer-first Issue/PR templates inherited by all repositories in `kaiverse-io` (unless overridden locally).

## Included Defaults
- `profile/README.md` — Public GitHub organization profile for `https://github.com/kaiverse-io`.
- `SECURITY.md` — Org-wide vulnerability reporting policy and Kaiverse threat scope.
- `CONTRIBUTING.md` — Org contribution standards (Conventional Commits, `OUTCOMES.md` / `CONSTITUTION.md` evidence tiers, Blind Witness review, zero `Co-authored-by`).
- `CODE_OF_CONDUCT.md` — Contributor Covenant v2.1 tailored to `kaiverse-io`.
- `CODEOWNERS` — Default code ownership for `kaiverse-io/.github`.
- `.github/copilot-instructions.md` — Repository-scoped Copilot / coding-agent instructions.
- `.github/ISSUE_TEMPLATE/adlc_agent_task.yml` — ADLC Agent Task form (`adlc:candidate`, aligned with `adlc-ready-gate`).
- `.github/ISSUE_TEMPLATE/adr_rfd.yml` — Architecture Decision / Cross-Repo RFD form.
- `.github/ISSUE_TEMPLATE/feature_discovery.yml` — Feature & customer-discovery issue form (persona, assumption ID, evidence tier, success/kill signal).
- `.github/ISSUE_TEMPLATE/bug_report.yml` — Reproducible bug report (`T1` observed evidence).
- `.github/ISSUE_TEMPLATE/config.yml` — Links vulnerability reports privately to `SECURITY.md`.
- `.github/PULL_REQUEST_TEMPLATE.md` — `## Summary`, `## Customer & Outcome`, and `## Verification & Safety` checklist.
- `renovate-preset.json` — Shared Renovate baseline (weekly schedule, 7-day minimum release age for external packages and 0-day override for internal `kaiverse-io` packages, GitHub Action digest pinning, Dependabot CVE split).

## Reusable CI Primitives
- `.github/actions/setup-kaiverse-python/action.yml` — Composite action setting up SHA-pinned `astral-sh/setup-uv`, cached pinned `just`, and optional `gitleaks`.
- `.github/workflows/reusable-product-gate.yaml` — `workflow_call` reusable workflow implementing `Customer & Outcome check`.

## Governance-as-Code
- `governance/org-policy.json` — Project-agnostic declarative defaults for `kaiverse-io` repositories and Projects V2 (merge settings, Actions permissions, Dependabot/secret scanning, 3-ruleset templates, `standard_labels`, `custom_properties_schema`, and `project_schema`).
- `scripts/sync_org_protection.py` — Pure stdlib Python 3 tool (`--check`, `--apply`, `--dry-run`, `--repo`, `--overrides`, `--skip-org-properties`, `--skip-projects`) that dynamically discovers org repositories and open Projects V2 via `gh api` and converges protection, labels, and schemas.
- `docs/org-governance.md` — Architecture reference, `adlc-gate` exclusion rationale, usage guide, and org UI checklist.
