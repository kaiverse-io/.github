# Kaiverse Organization Governance & Branch Protection

This repository (`kaiverse-io/.github`) is the canonical source of truth for organization-wide security policy, community health defaults, and repository governance-as-code across `kaiverse-io`.

## Source of Truth

| Artifact | Purpose |
| --- | --- |
| `SECURITY.md` | Organization-wide vulnerability disclosure policy inherited by repos without a local `SECURITY.md`. |
| `CODEOWNERS` | Default ownership (`*   @km2411`) for `kaiverse-io/.github`. |
| `governance/org-policy.json` | Declarative baseline for all 13 `kaiverse-io` repositories (settings, Actions permissions, security features, rulesets, required status checks). |
| `scripts/sync_org_protection.py` | Pure stdlib Python 3 CLI to audit (`--check`) and idempotently converge (`--apply`) repository settings via `gh api`. |
| `.github/workflows/governance-check.yaml` | CI gate (`Governance policy check`) validating `org-policy.json`, `.env.example` safety, and `sync_org_protection.py`. |

## Three-Ruleset Architecture

Rather than lumping all controls into one ruleset, each non-empty repository uses up to three focused GitHub rulesets so status checks can never be bypassed even when a founder/admin resolves a solo-review deadlock.

### 1. `default-branch-protection` (`target: "branch"`, `bypass_actors: []`)

Applied to `~DEFAULT_BRANCH` on every non-empty repository with **zero bypass actors**:

- Blocks branch deletion (`deletion`) and force-pushes (`non_fast_forward`).
- Requires linear commit history (`required_linear_history`) and allows only `squash` or `rebase` merges.
- Requires pull requests with conversation thread resolution (`required_review_thread_resolution: true`) and extra approval for unattributed changes (`require_extra_approval_for_unattributed_changes: true`).
- Enforces strict `required_status_checks` (`strict_required_status_checks_policy: true`, `do_not_enforce_on_create: false`) whenever `required_checks` in `governance/org-policy.json` is non-empty.

Because `bypass_actors` is empty, **not even repository admins can push directly to the default branch or merge with failing required status checks**.

### 2. `codeowners-and-review-gate` (`target: "branch"`, `bypass_actors: [Actor 5]`)

Applied to `~DEFAULT_BRANCH` on active repositories that enforce peer/code-owner review:

- Requires `1` approving review, dismisses stale approvals on new pushes (`dismiss_stale_reviews_on_push: true`), requires review thread resolution, and enforces `require_code_owner_review` per repo configuration.
- Grants `bypass_actors` to `Actor 5` (`RepositoryRole`: **Admin**) with `bypass_mode: "pull_request"`.

**Why `Actor 5` bypasses only this ruleset:** In a small/founder-led organization, GitHub forbids PR authors from approving their own pull requests. Setting `bypass_mode: "pull_request"` on `codeowners-and-review-gate` allows a repository admin to merge their own PR once CI passes without disabling review requirements for other contributors or bots—while `default-branch-protection` (`bypass_actors: []`) still forbids direct pushes and requires green status checks.

> **Rollout exceptions:** `kalainova` temporarily sets `require_code_owner_review: false` until PR #185 lands and updates its `CODEOWNERS` from `@kaiverse-io` to `@km2411`. `demo-repository`, `dhanyai` (empty), and `kaiverse-website` (default branch `master`, no `CODEOWNERS` yet) omit this ruleset.

### 3. `push-hygiene` (`target: "push"`, `bypass_actors: []`)

Applied to all **private, non-empty** repositories (`workforce`, `marqe`, `kalainova`, `atlas`, `kbm-desk`, `aither`, `kaiverse-website`, `demo-repository`):

- `max_file_size`: `25` MB cap per pushed file.
- `file_path_restriction`: blocks `.env`, `**/.env`, `.env.local`, `**/.env.local`, `.env.production`, `**/.env.production`, `*.pem`, `*.key`, `**/id_rsa`, `**/id_ed25519`.
- **Safe for templates:** `.env.example` and `**/.env.example` are explicitly **not** matched by these patterns and continue to push normally.

### Obsolete Rulesets

Any legacy ruleset listed in `obsolete_rulesets` (currently `["protect-force-push"]`) is flagged as drift by `--check` and deleted by `--apply`.

## Why `adlc-gate` Is Excluded from `required_status_checks`

Workflows that use `on.pull_request.paths` filters—specifically `adlc-gate.yaml` (`Eval + security-review gate`), which triggers only on agent-affecting paths (`prompts/**`, `evals/**`, `src/*/core/**`, `infra/**`, etc.)—**must not** be listed in `required_status_checks`. When a path-filtered check is required, GitHub leaves PRs that do not touch those paths in a perpetual `Expected — Waiting for status to be reported` state, blocking merges.

By contrast, `product-gate.yaml` (`Customer & Outcome check`) has **no** `paths:` filter and runs on every PR, so it is safe to require and is included in `required_status_checks` on every repository that defines it.

## Repository Baseline Defaults

In addition to rulesets, `governance/org-policy.json` enforces:

- **Merge & branch hygiene:** `delete_branch_on_merge: true`, `allow_auto_merge: true`, `allow_squash_merge: true`, `allow_merge_commit: false`, `allow_rebase_merge: true`.
- **Actions token least privilege:** `default_workflow_permissions: "read"`, `can_approve_pull_request_reviews: false`.
- **Security automation:** `dependabot_alerts: true` and `dependabot_security_updates: true` on all non-empty repositories; `secret_scanning`, `secret_scanning_push_protection`, `secret_scanning_non_provider_patterns`, and `secret_scanning_validity_checks` enabled on all public non-empty repositories.

## Auditing and Enforcing (`sync_org_protection.py`)

Requires an authenticated `gh` CLI with repository admin permissions on `kaiverse-io`:

```bash
# Audit all 13 repos (read-only; exits non-zero on drift)
python3 scripts/sync_org_protection.py --check

# Audit a single repo
python3 scripts/sync_org_protection.py --check --repo workforce

# Preview planned mutations without changing GitHub
python3 scripts/sync_org_protection.py --apply --dry-run

# Converge a single repo (e.g., canary rollout)
python3 scripts/sync_org_protection.py --apply --repo .github

# Converge all repos in governance/org-policy.json
python3 scripts/sync_org_protection.py --apply
```

`--check` also queries `GET /repos/{owner}/{repo}/codeowners/errors` for repositories with `expect_codeowners: true`. Because `CODEOWNERS` is a Git-tracked file, syntax or unknown-owner errors (such as `@kaiverse-io` instead of `@km2411`) must be fixed via PR in the target repository.

## Remaining Org-UI Settings (`admin:org` Required)

Two organization-level controls cannot be configured via repository endpoints and must be verified in the GitHub Organization UI by an owner (`admin:org`):

1. **Create `@kaiverse-io/founders` team:** Create the `founders` team under `kaiverse-io` with appropriate repository access if team-based `CODEOWNERS` references are desired alongside `@km2411`.
2. **Confirm Billing hard-stop budgets:** In **Organization Settings → Billing & plans → Budgets and alerts**, verify monthly spending limits and hard stops (stop usage when budget is reached) for GitHub Actions, Packages/storage, and security/Copilot seats.
