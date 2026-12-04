# Copilot Instructions — `kaiverse-io/.github`

This repository holds organization-wide community health defaults, reusable CI primitives, and governance-as-code for `kaiverse-io`.

## Key References
- [docs/org-governance.md](../docs/org-governance.md) — Three-ruleset architecture, custom properties, label conventions, and `adlc-gate` exclusion rationale.
- [governance/org-policy.json](../governance/org-policy.json) — Declarative policy for all `kaiverse-io` repositories, org custom properties schema, and canonical `standard_labels`.
- [scripts/sync_org_protection.py](../scripts/sync_org_protection.py) — Stdlib-only Python 3 CLI (`--check`, `--apply`, `--dry-run`, `--repo`) that audits and converges settings via `gh api`.

## Non-Negotiable Conventions
- **SHA-pin all GitHub Actions:** Every `uses:` in `.github/workflows/` and `.github/actions/` must pin a full 40-character commit SHA with a version comment (e.g., `uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`).
- **Additive label syncing only:** Never delete existing repository-specific labels in `sync_org_protection.py`.
- **Stdlib only:** Keep `scripts/sync_org_protection.py` free of third-party dependencies so it runs in minimal CI and local environments.
- **No AI attribution trailers & never skip hooks:** Zero `Co-authored-by` / `Co-Authored-By` trailers in commits; never use `--no-verify`.
- **Validate locally:** Run `python3 -B -m py_compile scripts/sync_org_protection.py` and keep `Governance policy check` passing before pushing.
