# Kaiverse Organization Governance & Branch Protection

This repository (`kaiverse-io/.github`) is the canonical source of truth for organization-wide security policy, community health defaults, reusable CI primitives, and project-agnostic governance-as-code across `kaiverse-io`.

## Source of Truth

| Artifact | Purpose |
| --- | --- |
| `SECURITY.md` | Organization-wide vulnerability disclosure policy inherited by repos without a local `SECURITY.md`. |
| `CONTRIBUTING.md` | Default contribution guide (Conventional Commits, `OUTCOMES.md` & `CONSTITUTION.md` contracts, Blind Witness review, Renovate/Dependabot split). |
| `CODE_OF_CONDUCT.md` | Contributor Covenant v2.1 enforced by `@kaiverse-io/founders`. |
| `profile/README.md` | Public organization profile rendered at `https://github.com/kaiverse-io`. |
| `CODEOWNERS` | Default ownership (`*   @kaiverse-io/founders`) for `kaiverse-io/.github`. |
| `.github/actions/setup-kaiverse-python/action.yml` | Composite action setting up SHA-pinned `uv` / Python and cached pinned `just` (+ optional `gitleaks`). |
| `.github/workflows/reusable-product-gate.yaml` | Reusable `workflow_call` `Customer & Outcome check` for `feat:` PRs. |
| `governance/org-policy.json` | Project-agnostic declarative defaults for `kaiverse-io` repositories and Projects V2 (settings, Actions permissions, security features, rulesets, `standard_labels`, `custom_properties_schema`, `project_schema`). |
| `scripts/sync_org_protection.py` | Pure stdlib Python 3 CLI to dynamically discover org repositories and open Projects V2, audit (`--check`), and idempotently converge (`--apply`) settings, rulesets, labels, and schemas via `gh api`. |
| `.github/workflows/governance-check.yaml` | CI gate (`Governance policy check`) validating `org-policy.json`, `.env.example` safety, `renovate-preset.json`, issue/PR templates, SHA-pinned Actions, and `sync_org_protection.py`. |

## Dynamic Discovery & Optional Private Overrides

To avoid publishing private repository inventories or rollout details on this public repository, `governance/org-policy.json` defines **only project-agnostic defaults and schemas**.

At runtime, `scripts/sync_org_protection.py`:
1. Discovers non-archived repositories dynamically via `GET /orgs/{org}/repos`.
2. Skips empty repositories (`size == 0`) for labels, Dependabot, rulesets, and `CODEOWNERS`.
3. Enables `push-hygiene` automatically on non-empty `private` repositories.
4. Enables `codeowners-and-review-gate` automatically when a repository defines `CODEOWNERS`.
5. Infers baseline `required_checks` from `.github/workflows/` (`Governance policy check`, `Customer & Outcome check`, and `CI` / existing live CI checks).
6. Discovers open Projects V2 dynamically via GraphQL (`is:open`) and validates `Status` and `Priority` fields.
7. Optionally accepts `--overrides <path/to/overrides.json>` (stored outside this public repo) for per-repo `required_checks` or `custom_properties` overrides.

## Three-Ruleset Architecture

Rather than lumping all controls into one ruleset, each non-empty repository uses up to three focused GitHub rulesets so status checks can never be bypassed even when an admin resolves a solo-review deadlock.

### 1. `default-branch-protection` (`target: "branch"`, `bypass_actors: []`)

Applied to `~DEFAULT_BRANCH` on every non-empty repository with **zero bypass actors**:

- Blocks branch deletion (`deletion`) and force-pushes (`non_fast_forward`).
- Requires linear commit history (`required_linear_history`) and allows only `squash` or `rebase` merges.
- Requires pull requests with conversation thread resolution (`required_review_thread_resolution: true`).
- Enforces strict `required_status_checks` (`strict_required_status_checks_policy: true`, `do_not_enforce_on_create: false`) whenever `required_checks` is non-empty.

Because `bypass_actors` is empty, **not even repository admins can push directly to the default branch or merge with failing required status checks**.

### 2. `codeowners-and-review-gate` (`target: "branch"`, `bypass_actors: [Actor 5]`)

Configured on `~DEFAULT_BRANCH` on repositories that define `CODEOWNERS` (currently `"enforcement": "disabled"` in solo-maintainer mode so self-authored PRs can auto-merge once CI passes; flip `"enforcement": "active"` when a second human or bot PR author is active):

- Requires `1` approving review, dismisses stale approvals on new pushes (`dismiss_stale_reviews_on_push: true`), requires review thread resolution, and enforces `require_code_owner_review: true`.
- Grants `bypass_actors` to `Actor 5` (`RepositoryRole`: **Admin**) with `bypass_mode: "pull_request"`.

**Why `Actor 5` bypasses only this ruleset (when active):** GitHub forbids PR authors from approving their own pull requests. Setting `bypass_mode: "pull_request"` on `codeowners-and-review-gate` allows a repository admin to merge their own PR once CI passes without disabling review requirements for other contributors—while `default-branch-protection` (`bypass_actors: []`) still forbids direct pushes and requires green status checks.

### 3. `push-hygiene` (`target: "push"`, `bypass_actors: []`)

Applied to all **private, non-empty** repositories:

- `max_file_size`: `25` MB cap per pushed file.
- `file_path_restriction`: blocks `.env`, `**/.env`, `.env.local`, `**/.env.local`, `.env.production`, `**/.env.production`, `*.pem`, `*.key`, `**/id_rsa`, `**/id_ed25519`.
- **Safe for templates:** `.env.example` and `**/.env.example` are explicitly **not** matched by these patterns and continue to push normally.

### Obsolete Rulesets

Any legacy ruleset listed in `obsolete_rulesets` (currently `["protect-force-push"]`) is flagged as drift by `--check` and deleted by `--apply`.

## Why `adlc-gate` Is Excluded from `required_status_checks`

Workflows that use `on.pull_request.paths` filters—specifically `adlc-gate.yaml` (`Eval + security-review gate`), which triggers only on agent-affecting paths (`prompts/**`, `evals/**`, `src/*/core/**`, `infra/**`, etc.)—**must not** be listed in `required_status_checks`. When a path-filtered check is required, GitHub leaves PRs that do not touch those paths in a perpetual `Expected — Waiting for status to be reported` state, blocking merges.

By contrast, `product-gate.yaml` (`Customer & Outcome check`, also available via `.github/workflows/reusable-product-gate.yaml`) has **no** `paths:` filter and runs on every PR, so it is safe to require on every repository that defines it.

## Canonical Labels, Templates, Projects & Custom Properties

### Standard Labels (Strictly Additive)

`governance/org-policy.json` defines `standard_labels` (`adlc:auto`, `adlc:candidate`, `needs-human-review`, `security`, `governance`, `outcome-validated`, `blocked-external`, `breaking`). `sync_org_protection.py` creates missing labels (`POST`) and updates drifted color/description (`PATCH`) on non-empty repositories without **ever** deleting existing repository-specific labels.

**IssueType vs. Labels:** Use GitHub Organization **Issue Types** (`Feature`, `Bug`, `Task`) to classify issue kind rather than duplicating `priority:*` or `bug`/`enhancement` labels per repo, and reserve repository labels for routing/domain scopes (`adlc:auto`, `adlc:candidate`, etc.).

### Issue Templates & `adlc-ready-gate` Alignment

`kaiverse-io/.github/.github/ISSUE_TEMPLATE/` defines the organization defaults (`feature_discovery.yml`, `adlc_agent_task.yml`, `bug_report.yml`, `adr_rfd.yml`, `config.yml`). Both `feature_discovery.yml` and `bug_report.yml` include a dedicated `Acceptance Criteria` field (`- [ ] ...`) so issues created via forms can be promoted directly to `adlc:auto`. Repositories must **not** add an isolated `.github/ISSUE_TEMPLATE/` directory unless they also mirror the core org templates and `config.yml` (otherwise GitHub hides org templates).

### Project V2 Schema & Milestones

`governance/org-policy.json` (`project_schema`) standardizes all open `kaiverse-io` GitHub Projects on:
- **`Status`:** `Todo`, `Ready`, `In Progress`, `In Review`, `Done`
- **`Priority`:** `P0`, `P1`, `P2`, `P3`

`sync_org_protection.py` audits and converges `Status` / `Priority` schemas on open Projects V2 (preserving option IDs; pass `--skip-projects` to omit). Because GitHub's GraphQL API exposes no mutation to enable built-in Project V2 workflows, maintainers must toggle **`Item closed → Done`** and **`Pull request merged → Done`** in each Project's **Workflows** UI.

**Milestones:** Versioned libraries/tools use semver release milestones (`vX.Y.Z`); product roadmaps use `Stage N` / `Horizon N` / `MVP N` / `Phase N` gates rather than calendar sprint dates.

### Organization ADLC Variables

For repositories opting into `adlc-dispatch.yaml`, configure `ADLC_INGRESS_URL`, `ADLC_WIF_PROVIDER`, `ADLC_WIF_SERVICE_ACCOUNT`, and `ADLC_REQUIRE_ISSUE_TYPE=true` once at the **Organization** Actions level so each repository only supplies `ADLC_PROJECT_NUMBER`.

### Organization Custom Properties

`custom_properties_schema` defines five required organization properties editable by `org_actors`:

- `tier` (`single_select`, default `domain`): `floor`, `os`, `engine`, `world`, `domain`, `governance`, `web`, `sandbox`
- `stage` (`single_select`, default `park`): `build`, `dogfood`, `validate`, `park`, `sandbox`
- `chassis_managed` (`true_false`, default `"false"`)
- `has_cli` (`true_false`, default `"false"`)
- `saas_externalizable` (`true_false`, default `"false"`)

On full-org runs (unless `--skip-org-properties` is passed), `sync_org_protection.py` audits and converges the org schema (`PUT /orgs/{org}/properties/schema/{name}`). Per-repo values can be converged when `--overrides` is supplied.

## Repository Baseline Defaults & Dependency Split

In addition to rulesets, `governance/org-policy.json` enforces:

- **Merge & branch hygiene:** `delete_branch_on_merge: true`, `allow_auto_merge: true`, `allow_squash_merge: true`, `allow_merge_commit: false`, `allow_rebase_merge: true`.
- **Actions token least privilege:** `default_workflow_permissions: "read"`, `can_approve_pull_request_reviews: false`. Repos with a `release-please.yaml` workflow get `true` for the second setting, because GitHub uses one switch for creating and approving pull requests and release-please needs it to open release PRs.
- **Security automation:** `dependabot_alerts: true` and `dependabot_security_updates: true` on all non-empty repositories; `secret_scanning`, `secret_scanning_push_protection`, `secret_scanning_non_provider_patterns`, and `secret_scanning_validity_checks` enabled on all public non-empty repositories.
- **Dependabot vs Renovate:** Dependabot handles immediate CVE security alerts/updates; `renovate-preset.json` configures scheduled weekly dependency PRs (`minimumReleaseAge: "7 days"` with `"0 days"` override for `kaiverse-io/*` and `ghcr.io/kaiverse-io/*`, `prConcurrentLimit: 5`, `vulnerabilityAlerts.enabled: false`) and GitHub Action digest pinning.

## Auditing and Enforcing (`sync_org_protection.py`)

Requires an authenticated `gh` CLI with repository and organization admin permissions on `kaiverse-io`:

```bash
# Audit all org repos, custom property schema, and open Projects V2 (exits non-zero on drift)
python3 scripts/sync_org_protection.py --check

# Audit repos without checking org-level custom property schema or Projects V2
python3 scripts/sync_org_protection.py --check --skip-org-properties --skip-projects

# Audit a single repo
python3 scripts/sync_org_protection.py --check --repo .github

# Preview planned mutations without changing GitHub
python3 scripts/sync_org_protection.py --apply --dry-run

# Apply with an external private overrides file
python3 scripts/sync_org_protection.py --apply --overrides /path/to/repo-overrides.json
```

`--check` also queries `GET /repos/{owner}/{repo}/codeowners/errors` when `CODEOWNERS` exists and warns if a local `.github/ISSUE_TEMPLATE/` directory hides the organization defaults.

## Organization Teams & Billing Follow-ups

`@kaiverse-io/founders` owns `CODEOWNERS` across the organization.

Remaining UI check:
1. **Confirm Billing hard-stop budgets (`admin:org` UI):** In **Organization Settings → Billing & plans → Budgets and alerts**, verify monthly spending limits and hard stops for GitHub Actions, Packages/storage, and security/Copilot seats.
