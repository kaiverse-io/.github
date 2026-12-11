# Kaiverse Organization Governance & Branch Protection

This repository (`kaiverse-io/.github`) is the canonical source of truth for organization-wide security policy, community health defaults, reusable CI primitives, and repository governance-as-code across `kaiverse-io`.

## Source of Truth

| Artifact | Purpose |
| --- | --- |
| `SECURITY.md` | Organization-wide vulnerability disclosure policy inherited by repos without a local `SECURITY.md`. |
| `CONTRIBUTING.md` | Default contribution guide (Conventional Commits, `OUTCOMES.md` & `CONSTITUTION.md` contracts, Blind Witness review, Renovate/Dependabot split). |
| `CODE_OF_CONDUCT.md` | Contributor Covenant v2.1 enforced by `@kaiverse-io/founders`. |
| `profile/README.md` | Public organization profile rendered at `https://github.com/kaiverse-io`. |
| `CODEOWNERS` | Default ownership (`*   @kaiverse-io/founders`) for `kaiverse-io/.github`, backed by `@kaiverse-io/founders` (`privacy: closed` / Visible, maintainer `km2411`, `admin` across all 13 repos). |
| `.github/actions/setup-kaiverse-python/action.yml` | Composite action setting up SHA-pinned `uv` / Python and cached pinned `just` (+ optional `gitleaks`). |
| `.github/workflows/reusable-product-gate.yaml` | Reusable `workflow_call` `Customer & Outcome check` for `feat:` PRs. |
| `governance/org-policy.json` | Declarative baseline for all 13 `kaiverse-io` repositories (settings, Actions permissions, security features, rulesets, required status checks, `standard_labels`, `custom_properties_schema`, and per-repo `properties`). |
| `scripts/sync_org_protection.py` | Pure stdlib Python 3 CLI to audit (`--check`) and idempotently converge (`--apply`) repository settings, custom properties, and additive labels via `gh api`. |
| `.github/workflows/governance-check.yaml` | CI gate (`Governance policy check`) validating `org-policy.json`, `.env.example` safety, `renovate-preset.json`, issue/PR templates, SHA-pinned Actions, and `sync_org_protection.py`. |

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

> **Rollout exceptions:** `kalainova` temporarily sets `require_code_owner_review: false` until PR #185 lands and updates its `CODEOWNERS` from `@kaiverse-io` to `@kaiverse-io/founders`. `demo-repository`, `dhanyai` (empty), and `kaiverse-website` (default branch `master`, no `CODEOWNERS` yet) omit this ruleset.

### 3. `push-hygiene` (`target: "push"`, `bypass_actors: []`)

Applied to all **private, non-empty** repositories (`workforce`, `marqe`, `kalainova`, `atlas`, `kbm-desk`, `aither`, `kaiverse-website`, `demo-repository`):

- `max_file_size`: `25` MB cap per pushed file.
- `file_path_restriction`: blocks `.env`, `**/.env`, `.env.local`, `**/.env.local`, `.env.production`, `**/.env.production`, `*.pem`, `*.key`, `**/id_rsa`, `**/id_ed25519`.
- **Safe for templates:** `.env.example` and `**/.env.example` are explicitly **not** matched by these patterns and continue to push normally.

### Obsolete Rulesets

Any legacy ruleset listed in `obsolete_rulesets` (currently `["protect-force-push"]`) is flagged as drift by `--check` and deleted by `--apply`.

## Why `adlc-gate` Is Excluded from `required_status_checks`

Workflows that use `on.pull_request.paths` filters—specifically `adlc-gate.yaml` (`Eval + security-review gate`), which triggers only on agent-affecting paths (`prompts/**`, `evals/**`, `src/*/core/**`, `infra/**`, etc.)—**must not** be listed in `required_status_checks`. When a path-filtered check is required, GitHub leaves PRs that do not touch those paths in a perpetual `Expected — Waiting for status to be reported` state, blocking merges.

By contrast, `product-gate.yaml` (`Customer & Outcome check`, also available via `.github/workflows/reusable-product-gate.yaml`) has **no** `paths:` filter and runs on every PR, so it is safe to require and is included in `required_status_checks` on every repository that defines it.

## Canonical Labels & Custom Properties

### Standard Labels (Strictly Additive)

`governance/org-policy.json` defines `standard_labels` (`adlc:auto`, `adlc:candidate`, `needs-human-review`, `security`, `governance`, `outcome-validated`, `blocked-external`, `breaking`). `sync_org_protection.py` creates missing labels (`POST`) and updates drifted color/description (`PATCH`) on non-empty repositories without **ever** deleting existing repository-specific labels.

**IssueType vs. Labels:** Use GitHub Organization **Issue Types** (`Feature`, `Bug`, `Task`) to classify issue kind rather than duplicating `priority:*` or `bug`/`enhancement` labels per repo, and reserve repository labels for routing/domain scopes (`stage-1`, `horizon-*`, `adlc:auto`, `adlc:candidate`, `parked`, etc.).

### Issue Templates & `adlc-ready-gate` Alignment

`kaiverse-io/.github/.github/ISSUE_TEMPLATE/` defines the organization defaults (`feature_discovery.yml`, `adlc_agent_task.yml`, `bug_report.yml`, `adr_rfd.yml`, `config.yml`). Both `feature_discovery.yml` and `bug_report.yml` include a dedicated `Acceptance Criteria` field (`- [ ] ...`) so issues created via forms can be promoted directly to `adlc:auto`. Repositories must **not** add an isolated `.github/ISSUE_TEMPLATE/` directory unless they also mirror the core org templates and `config.yml` (otherwise GitHub hides org templates).

### Project V2 Schema & Milestones

`governance/org-policy.json` (`project_schema`) standardizes all `kaiverse-io` GitHub Projects on:
- **`Status`:** `Todo`, `Ready`, `In Progress`, `In Review`, `Done`
- **`Priority`:** `P0`, `P1`, `P2`, `P3`

`sync_org_protection.py` audits and converges `Status` / `Priority` schemas (preserving option IDs; pass `--skip-projects` to omit). Because GitHub's GraphQL API exposes no mutation to enable built-in Project V2 workflows, maintainers must toggle **`Item closed → Done`** and **`Pull request merged → Done`** in each Project's **Workflows** UI.

**Milestones:** Versioned libraries/tools (`chassis`, `kbm-desk`) use semver/stage release milestones (`v0.29.0`, `M6`, etc.); product roadmaps use `Stage N` / `Horizon N` / `MVP N` / `Phase N` gates rather than calendar sprint dates.

### Organization ADLC Variables

For repositories opting into `chassis` `adlc-dispatch.yaml`, configure `ADLC_INGRESS_URL`, `ADLC_WIF_PROVIDER`, `ADLC_WIF_SERVICE_ACCOUNT`, and `ADLC_REQUIRE_ISSUE_TYPE=true` once at the **Organization** Actions level so each repository only supplies `ADLC_PROJECT_NUMBER`.

### Organization Custom Properties

`custom_properties_schema` defines five required organization properties editable by `org_actors`:

- `tier` (`single_select`, default `domain`): `floor`, `os`, `engine`, `world`, `domain`, `governance`, `web`, `sandbox`
- `stage` (`single_select`, default `park`): `build`, `dogfood`, `validate`, `park`, `sandbox`
- `chassis_managed` (`true_false`, default `"false"`)
- `has_cli` (`true_false`, default `"false"`)
- `saas_externalizable` (`true_false`, default `"false"`)

On full-org runs (unless `--skip-org-properties` is passed), `sync_org_protection.py` audits and converges the org schema (`PUT /orgs/{org}/properties/schema/{name}`), and for every repository (including empty repositories) it audits and converges per-repo `properties` values (`PATCH /orgs/{org}/properties/values`).

## Repository Baseline Defaults & Dependency Split

In addition to rulesets, `governance/org-policy.json` enforces:

- **Merge & branch hygiene:** `delete_branch_on_merge: true`, `allow_auto_merge: true`, `allow_squash_merge: true`, `allow_merge_commit: false`, `allow_rebase_merge: true`.
- **Actions token least privilege:** `default_workflow_permissions: "read"`, `can_approve_pull_request_reviews: false`.
- **Security automation:** `dependabot_alerts: true` and `dependabot_security_updates: true` on all non-empty repositories; `secret_scanning`, `secret_scanning_push_protection`, `secret_scanning_non_provider_patterns`, and `secret_scanning_validity_checks` enabled on all public non-empty repositories.
- **Dependabot vs Renovate:** Dependabot handles immediate CVE security alerts/updates; `renovate-preset.json` configures scheduled weekly dependency PRs (`minimumReleaseAge: "7 days"` with `"0 days"` override for `kaiverse-io/*` and `ghcr.io/kaiverse-io/*`, `prConcurrentLimit: 5`, `vulnerabilityAlerts.enabled: false`) and GitHub Action digest pinning.

## Auditing and Enforcing (`sync_org_protection.py`)

Requires an authenticated `gh` CLI with repository and organization admin permissions on `kaiverse-io`:

```bash
# Audit all 13 repos + org custom property schema (read-only; exits non-zero on drift)
python3 scripts/sync_org_protection.py --check

# Audit repos without checking org-level custom property schema
python3 scripts/sync_org_protection.py --check --skip-org-properties

# Audit a single repo
python3 scripts/sync_org_protection.py --check --repo workforce

# Preview planned mutations without changing GitHub
python3 scripts/sync_org_protection.py --apply --dry-run

# Converge a single repo (e.g., canary rollout)
python3 scripts/sync_org_protection.py --apply --repo .github

# Converge org schema and all repos in governance/org-policy.json
python3 scripts/sync_org_protection.py --apply
```

`--check` also queries `GET /repos/{owner}/{repo}/codeowners/errors` for repositories with `expect_codeowners: true`. Because `CODEOWNERS` is a Git-tracked file, syntax or unknown-owner errors (such as `@kaiverse-io` instead of `@kaiverse-io/founders`) must be fixed via PR in the target repository.

## Organization Teams & Remaining Follow-ups

`@kaiverse-io/founders` (`privacy: closed` / Visible, maintainer `km2411`, `admin` across all 13 repositories) is live and owns `CODEOWNERS` across the organization.

Remaining items:

1. **Confirm Billing hard-stop budgets (`admin:org` UI):** In **Organization Settings → Billing & plans → Budgets and alerts**, verify monthly spending limits and hard stops (stop usage when budget is reached) for GitHub Actions, Packages/storage, and security/Copilot seats.
2. **`kalainova` post-PR `#185` follow-up:** Once `kalainova` PR #185 lands and switches `CODEOWNERS` from `@kaiverse-io` to `@kaiverse-io/founders`, flip `require_code_owner_review` to `true` in `governance/org-policy.json` and run `python3 scripts/sync_org_protection.py --apply --repo kalainova`.
