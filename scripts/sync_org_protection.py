#!/usr/bin/env python3
"""Audit and converge Kaiverse GitHub repository security and ruleset settings.

Reads declarative policy from governance/org-policy.json and inspects or applies
settings across kaiverse-io repositories via `gh api` using Python stdlib only.
"""

from __future__ import annotations

import argparse
import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = REPO_ROOT / "governance" / "org-policy.json"


class GhApiError(RuntimeError):
    """Raised when a GitHub API call fails unexpectedly."""

    def __init__(self, status: int, message: str, body: Any = None) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.body = body


def gh_api(
    endpoint: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    """Call `gh api -i` and return (http_status, parsed_json_or_text)."""
    cmd = ["gh", "api", "-i", "--method", method, endpoint]
    stdin_data: str | None = None
    if payload is not None:
        cmd.extend(["-H", "Accept: application/vnd.github+json", "--input", "-"])
        stdin_data = json.dumps(payload)

    proc = subprocess.run(
        cmd,
        input=stdin_data,
        capture_output=True,
        text=True,
        check=False,
    )
    raw = proc.stdout
    if not raw.strip() and proc.stderr.strip():
        return (500 if proc.returncode else 200), proc.stderr.strip()

    # Split HTTP header block from response body.
    sep = "\r\n\r\n" if "\r\n\r\n" in raw else "\n\n"
    if sep in raw:
        header_block, body_text = raw.split(sep, 1)
    else:
        header_block, body_text = raw, ""

    status = 0
    for line in header_block.splitlines():
        if line.startswith("HTTP/"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])

    body_text = body_text.strip()
    parsed: Any = None
    if body_text:
        try:
            parsed = json.loads(body_text)
        except json.JSONDecodeError:
            parsed = body_text

    return status, parsed


def load_policy(path: Path) -> dict[str, Any]:
    """Load and minimally validate org-policy.json."""
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "repos" not in data or "rulesets" not in data:
        raise ValueError(f"Invalid policy structure in {path}")
    return data


def build_desired_rulesets(
    policy: dict[str, Any],
    repo_cfg: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Build the expected rulesets map {name: payload} for a single repo."""
    if repo_cfg.get("empty", False):
        return {}

    templates = policy["rulesets"]
    desired: dict[str, dict[str, Any]] = {}

    # 1. default-branch-protection
    dbp = copy.deepcopy(templates["default-branch-protection"])
    rsc_template = dbp.pop("required_status_checks_template", None)
    required_checks: list[str] = list(repo_cfg.get("required_checks", []))
    if required_checks and rsc_template is not None:
        rsc_rule = copy.deepcopy(rsc_template)
        rsc_rule["parameters"]["required_status_checks"] = [
            {"context": check} for check in required_checks
        ]
        dbp["rules"].append(rsc_rule)
    dbp["name"] = "default-branch-protection"
    desired["default-branch-protection"] = dbp

    # 2. codeowners-and-review-gate
    if repo_cfg.get("codeowners_gate", False):
        crg = copy.deepcopy(templates["codeowners-and-review-gate"])
        crg["name"] = "codeowners-and-review-gate"
        for rule in crg["rules"]:
            if rule.get("type") == "pull_request":
                rule["parameters"]["require_code_owner_review"] = bool(
                    repo_cfg.get("require_code_owner_review", False)
                )
        desired["codeowners-and-review-gate"] = crg

    # 3. push-hygiene (private non-empty repos only)
    if repo_cfg.get("push_hygiene", False) and repo_cfg.get("visibility") == "private":
        ph = copy.deepcopy(templates["push-hygiene"])
        ph["name"] = "push-hygiene"
        if ph.get("conditions") is None:
            ph.pop("conditions", None)
        desired["push-hygiene"] = ph

    return desired


def _normalize_bypass_actors(actors: list[dict[str, Any]] | None) -> list[tuple[str, int, str]]:
    if not actors:
        return []
    return sorted(
        (
            str(a.get("actor_type", "")),
            int(a.get("actor_id", 0)),
            str(a.get("bypass_mode", "")),
        )
        for a in actors
    )


def _normalize_conditions(target: str, conditions: dict[str, Any] | None) -> dict[str, Any]:
    if target == "push" and not conditions:
        return {}
    return conditions or {}


def ruleset_diffs(desired: dict[str, Any], live: dict[str, Any]) -> list[str]:
    """Compare a desired ruleset against a live GitHub ruleset response."""
    diffs: list[str] = []
    target = desired.get("target", "")
    if live.get("target") != target:
        diffs.append(f"target: live={live.get('target')!r} desired={target!r}")
    if live.get("enforcement") != desired.get("enforcement"):
        diffs.append(
            f"enforcement: live={live.get('enforcement')!r} desired={desired.get('enforcement')!r}"
        )

    live_cond = _normalize_conditions(target, live.get("conditions"))
    des_cond = _normalize_conditions(target, desired.get("conditions"))
    if live_cond != des_cond:
        diffs.append(f"conditions: live={live_cond} desired={des_cond}")

    live_bypass = _normalize_bypass_actors(live.get("bypass_actors"))
    des_bypass = _normalize_bypass_actors(desired.get("bypass_actors"))
    if live_bypass != des_bypass:
        diffs.append(f"bypass_actors: live={live_bypass} desired={des_bypass}")

    live_rules = {r["type"]: r for r in live.get("rules", []) if "type" in r}
    des_rules = {r["type"]: r for r in desired.get("rules", []) if "type" in r}

    missing_types = sorted(set(des_rules) - set(live_rules))
    extra_types = sorted(set(live_rules) - set(des_rules))
    if missing_types:
        diffs.append(f"missing rules: {missing_types}")
    if extra_types:
        diffs.append(f"extra rules: {extra_types}")

    for rtype in sorted(set(des_rules) & set(live_rules)):
        des_params = des_rules[rtype].get("parameters", {})
        live_params = live_rules[rtype].get("parameters", {})
        if rtype == "required_status_checks":
            for key in ("strict_required_status_checks_policy", "do_not_enforce_on_create"):
                if live_params.get(key) != des_params.get(key):
                    diffs.append(
                        f"rule.{rtype}.{key}: live={live_params.get(key)!r} "
                        f"desired={des_params.get(key)!r}"
                    )
            live_ctx = sorted(
                str(c.get("context", ""))
                for c in live_params.get("required_status_checks", [])
            )
            des_ctx = sorted(
                str(c.get("context", ""))
                for c in des_params.get("required_status_checks", [])
            )
            if live_ctx != des_ctx:
                diffs.append(f"rule.{rtype}.contexts: live={live_ctx} desired={des_ctx}")
        elif rtype == "pull_request":
            for key, des_val in des_params.items():
                live_val = live_params.get(key)
                if key == "allowed_merge_methods" and isinstance(live_val, list):
                    if sorted(live_val) != sorted(des_val):
                        diffs.append(f"rule.{rtype}.{key}: live={live_val} desired={des_val}")
                elif live_val != des_val:
                    diffs.append(f"rule.{rtype}.{key}: live={live_val!r} desired={des_val!r}")
        elif rtype == "file_path_restriction":
            live_paths = live_params.get("restricted_file_paths", [])
            des_paths = des_params.get("restricted_file_paths", [])
            if live_paths != des_paths:
                diffs.append(
                    f"rule.{rtype}.restricted_file_paths: live={live_paths} desired={des_paths}"
                )
        else:
            for key, des_val in des_params.items():
                if live_params.get(key) != des_val:
                    diffs.append(
                        f"rule.{rtype}.{key}: live={live_params.get(key)!r} desired={des_val!r}"
                    )

    return diffs


def check_and_sync_repo(
    org: str,
    repo_name: str,
    repo_cfg: dict[str, Any],
    policy: dict[str, Any],
    *,
    apply: bool,
    dry_run: bool,
) -> tuple[bool, list[str]]:
    """Inspect (and optionally converge) one repository. Returns (ok, messages)."""
    notes: list[str] = []
    drifted = False
    failed = False
    is_empty = bool(repo_cfg.get("empty", False))
    defaults = policy["defaults"]

    status, repo_data = gh_api(f"/repos/{org}/{repo_name}")
    if status != 200 or not isinstance(repo_data, dict):
        return False, [f"FAIL: GET /repos/{org}/{repo_name} returned HTTP {status}: {repo_data}"]

    live_vis = repo_data.get("visibility")
    if live_vis != repo_cfg.get("visibility"):
        drifted = True
        notes.append(
            f"DRIFT visibility: live={live_vis!r} policy={repo_cfg.get('visibility')!r}"
        )

    live_branch = repo_data.get("default_branch")
    if live_branch != repo_cfg.get("default_branch"):
        drifted = True
        notes.append(
            f"DRIFT default_branch: live={live_branch!r} policy={repo_cfg.get('default_branch')!r}"
        )

    # 1. Repository merge/delete settings
    desired_settings = dict(defaults["repo_settings"])
    setting_diffs = {
        k: (repo_data.get(k), v)
        for k, v in desired_settings.items()
        if repo_data.get(k) != v
    }
    if setting_diffs:
        drifted = True
        summary = ", ".join(f"{k}: {lv}->{dv}" for k, (lv, dv) in setting_diffs.items())
        if apply:
            if dry_run:
                notes.append(f"DRY-RUN PATCH /repos/{org}/{repo_name} ({summary})")
            else:
                st, resp = gh_api(
                    f"/repos/{org}/{repo_name}",
                    method="PATCH",
                    payload=desired_settings,
                )
                if st in (200, 201):
                    notes.append(f"FIXED repo_settings ({summary})")
                else:
                    failed = True
                    notes.append(f"ERROR PATCH repo_settings HTTP {st}: {resp}")
        else:
            notes.append(f"DRIFT repo_settings ({summary})")

    # 2. Public secret scanning (public non-empty repos)
    sec_cfg = defaults["security"]
    if live_vis == "public" and not is_empty and sec_cfg.get("public_secret_scanning", False):
        sa = repo_data.get("security_and_analysis") or {}
        sec_fields = [
            ("secret_scanning", sec_cfg.get("public_secret_scanning", False)),
            ("secret_scanning_push_protection", sec_cfg.get("public_secret_scanning_push_protection", False)),
            ("secret_scanning_non_provider_patterns", sec_cfg.get("public_secret_scanning_non_provider_patterns", False)),
            ("secret_scanning_validity_checks", sec_cfg.get("public_secret_scanning_validity_checks", False)),
        ]
        sec_patch: dict[str, dict[str, str]] = {}
        sec_diffs: list[str] = []
        for field, enabled in sec_fields:
            target_status = "enabled" if enabled else "disabled"
            cur_status = (sa.get(field) or {}).get("status")
            if cur_status != target_status:
                sec_patch[field] = {"status": target_status}
                sec_diffs.append(f"{field}: {cur_status}->{target_status}")
        if sec_diffs:
            drifted = True
            if apply:
                if dry_run:
                    notes.append(
                        f"DRY-RUN PATCH /repos/{org}/{repo_name} security_and_analysis ({', '.join(sec_diffs)})"
                    )
                else:
                    st, resp = gh_api(
                        f"/repos/{org}/{repo_name}",
                        method="PATCH",
                        payload={"security_and_analysis": sec_patch},
                    )
                    if st in (200, 201):
                        notes.append(f"FIXED security_and_analysis ({', '.join(sec_diffs)})")
                    else:
                        failed = True
                        notes.append(
                            f"ERROR PATCH security_and_analysis HTTP {st}: {resp}"
                        )
            else:
                notes.append(f"DRIFT security_and_analysis ({', '.join(sec_diffs)})")

    # 3. GitHub Actions default workflow permissions
    desired_actions = dict(defaults["actions_permissions"])
    st, act_data = gh_api(f"/repos/{org}/{repo_name}/actions/permissions/workflow")
    if st == 200 and isinstance(act_data, dict):
        act_diffs = {
            k: (act_data.get(k), v)
            for k, v in desired_actions.items()
            if act_data.get(k) != v
        }
        if act_diffs:
            drifted = True
            summary = ", ".join(f"{k}: {lv}->{dv}" for k, (lv, dv) in act_diffs.items())
            if apply:
                if dry_run:
                    notes.append(
                        f"DRY-RUN PUT /repos/{org}/{repo_name}/actions/permissions/workflow ({summary})"
                    )
                else:
                    pst, presp = gh_api(
                        f"/repos/{org}/{repo_name}/actions/permissions/workflow",
                        method="PUT",
                        payload=desired_actions,
                    )
                    if pst in (200, 204):
                        notes.append(f"FIXED actions_permissions ({summary})")
                    else:
                        failed = True
                        notes.append(f"ERROR PUT actions_permissions HTTP {pst}: {presp}")
            else:
                notes.append(f"DRIFT actions_permissions ({summary})")
    elif st not in (404, 422):
        failed = True
        notes.append(f"ERROR GET actions/permissions/workflow HTTP {st}: {act_data}")

    if is_empty:
        notes.append("SKIP Dependabot/rulesets/CODEOWNERS (empty repository)")
        return ((not failed) if (apply and not dry_run) else (not drifted and not failed), notes)

    # 4. Dependabot alerts + automated security updates
    if sec_cfg.get("dependabot_alerts", False):
        st, resp = gh_api(f"/repos/{org}/{repo_name}/vulnerability-alerts")
        if st == 404:
            drifted = True
            if apply:
                if dry_run:
                    notes.append(f"DRY-RUN PUT /repos/{org}/{repo_name}/vulnerability-alerts")
                else:
                    pst, presp = gh_api(
                        f"/repos/{org}/{repo_name}/vulnerability-alerts",
                        method="PUT",
                    )
                    if pst in (200, 204):
                        notes.append("FIXED dependabot_alerts (enabled)")
                    else:
                        failed = True
                        notes.append(f"ERROR PUT vulnerability-alerts HTTP {pst}: {presp}")
            else:
                notes.append("DRIFT dependabot_alerts (disabled)")
        elif st != 204:
            notes.append(f"WARN GET vulnerability-alerts HTTP {st}: {resp}")

    if sec_cfg.get("dependabot_security_updates", False):
        st, resp = gh_api(f"/repos/{org}/{repo_name}/automated-security-fixes")
        if st == 200 and isinstance(resp, dict):
            if not resp.get("enabled", False):
                drifted = True
                if apply:
                    if dry_run:
                        notes.append(
                            f"DRY-RUN PUT /repos/{org}/{repo_name}/automated-security-fixes"
                        )
                    else:
                        pst, presp = gh_api(
                            f"/repos/{org}/{repo_name}/automated-security-fixes",
                            method="PUT",
                        )
                        if pst in (200, 204):
                            notes.append("FIXED dependabot_security_updates (enabled)")
                        else:
                            failed = True
                            notes.append(
                                f"ERROR PUT automated-security-fixes HTTP {pst}: {presp}"
                            )
                else:
                    notes.append("DRIFT dependabot_security_updates (disabled)")
        elif st not in (404, 422):
            notes.append(f"WARN GET automated-security-fixes HTTP {st}: {resp}")

    # 5. Rulesets (create, update, and remove obsolete)
    desired_rulesets = build_desired_rulesets(policy, repo_cfg)
    st, rs_list = gh_api(f"/repos/{org}/{repo_name}/rulesets")
    if st != 200 or not isinstance(rs_list, list):
        failed = True
        notes.append(f"ERROR GET rulesets HTTP {st}: {rs_list}")
    else:
        live_by_name: dict[str, dict[str, Any]] = {}
        for item in rs_list:
            rs_id = item.get("id")
            rs_name = item.get("name")
            if rs_id and rs_name:
                dst, detail = gh_api(f"/repos/{org}/{repo_name}/rulesets/{rs_id}")
                if dst == 200 and isinstance(detail, dict):
                    live_by_name[rs_name] = detail
                else:
                    failed = True
                    notes.append(f"ERROR GET rulesets/{rs_id} HTTP {dst}: {detail}")

        for rs_name, desired_rs in desired_rulesets.items():
            live_rs = live_by_name.get(rs_name)
            if live_rs is None:
                drifted = True
                if apply:
                    if dry_run:
                        notes.append(
                            f"DRY-RUN POST /repos/{org}/{repo_name}/rulesets ({rs_name})"
                        )
                    else:
                        pst, presp = gh_api(
                            f"/repos/{org}/{repo_name}/rulesets",
                            method="POST",
                            payload=desired_rs,
                        )
                        if pst in (200, 201):
                            notes.append(f"CREATED ruleset {rs_name}")
                        else:
                            failed = True
                            hint = _ruleset_error_hint(rs_name, pst, presp)
                            notes.append(f"ERROR POST ruleset {rs_name} HTTP {pst}: {presp}{hint}")
                else:
                    notes.append(f"DRIFT missing ruleset {rs_name}")
            else:
                diffs = ruleset_diffs(desired_rs, live_rs)
                if diffs:
                    drifted = True
                    rs_id = live_rs["id"]
                    diff_str = "; ".join(diffs)
                    if apply:
                        if dry_run:
                            notes.append(
                                f"DRY-RUN PUT /repos/{org}/{repo_name}/rulesets/{rs_id} "
                                f"({rs_name}: {diff_str})"
                            )
                        else:
                            pst, presp = gh_api(
                                f"/repos/{org}/{repo_name}/rulesets/{rs_id}",
                                method="PUT",
                                payload=desired_rs,
                            )
                            if pst in (200, 201):
                                notes.append(f"UPDATED ruleset {rs_name} ({diff_str})")
                            else:
                                failed = True
                                hint = _ruleset_error_hint(rs_name, pst, presp)
                                notes.append(
                                    f"ERROR PUT ruleset {rs_name} HTTP {pst}: {presp}{hint}"
                                )
                    else:
                        notes.append(f"DRIFT ruleset {rs_name} ({diff_str})")

        remove_names = list(policy.get("obsolete_rulesets", []))
        for managed_name in policy.get("rulesets", {}):
            if managed_name not in desired_rulesets and managed_name not in remove_names:
                remove_names.append(managed_name)

        for obs_name in remove_names:
            obs_rs = live_by_name.get(obs_name)
            if obs_rs is not None:
                drifted = True
                obs_id = obs_rs["id"]
                if apply:
                    if dry_run:
                        notes.append(
                            f"DRY-RUN DELETE /repos/{org}/{repo_name}/rulesets/{obs_id} "
                            f"(obsolete {obs_name})"
                        )
                    else:
                        dst, dresp = gh_api(
                            f"/repos/{org}/{repo_name}/rulesets/{obs_id}",
                            method="DELETE",
                        )
                        if dst in (200, 204):
                            notes.append(f"DELETED obsolete ruleset {obs_name} (id={obs_id})")
                        else:
                            failed = True
                            notes.append(
                                f"ERROR DELETE ruleset {obs_name} HTTP {dst}: {dresp}"
                            )
                else:
                    notes.append(f"DRIFT obsolete ruleset present: {obs_name} (id={obs_id})")

    # 6. CODEOWNERS validation (cannot be auto-remediated via settings API)
    if repo_cfg.get("expect_codeowners", False):
        prefix = "WARN" if (apply and not dry_run) else "DRIFT"
        st, co_resp = gh_api(f"/repos/{org}/{repo_name}/codeowners/errors")
        if st == 404:
            drifted = True
            notes.append(f"{prefix} CODEOWNERS missing (HTTP 404 on codeowners/errors; requires PR)")
        elif st == 200 and isinstance(co_resp, dict):
            errors = co_resp.get("errors", [])
            if errors:
                drifted = True
                first = errors[0]
                notes.append(
                    f"{prefix} CODEOWNERS has {len(errors)} syntax/owner error(s) "
                    f"(e.g. line {first.get('line')}: {first.get('kind')} - "
                    f"{first.get('source', '').strip()}; requires PR)"
                )
        else:
            failed = True
            notes.append(f"ERROR GET codeowners/errors HTTP {st}: {co_resp}")

    if failed:
        return False, notes
    if apply and not dry_run:
        return not failed, notes
    return not drifted, notes


def _ruleset_error_hint(rs_name: str, status: int, resp: Any) -> str:
    """Return actionable guidance for known GitHub Ruleset API edge cases."""
    msg = json.dumps(resp) if isinstance(resp, dict) else str(resp)
    if status == 422 and rs_name == "codeowners-and-review-gate" and "bypass" in msg.lower():
        return (
            " [hint: verify bypass_mode ('pull_request' vs 'always') for "
            "RepositoryRole actor_id=5 on this repo plan]"
        )
    if status == 422 and rs_name == "push-hygiene":
        return " [hint: push rulesets require GitHub Team/Enterprise on private repos]"
    return ""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit or converge kaiverse-io repository security and rulesets.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Audit repositories against org-policy.json (default; exits non-zero on drift).",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Apply policy changes to repositories via gh api.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned mutations without modifying GitHub.",
    )
    parser.add_argument(
        "--repo",
        action="append",
        dest="repos",
        default=[],
        help="Target specific repository name(s); may be repeated.",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=DEFAULT_POLICY_PATH,
        help=f"Path to org-policy.json (default: {DEFAULT_POLICY_PATH}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    policy = load_policy(args.policy)
    org = policy["org"]
    all_repos: dict[str, dict[str, Any]] = policy["repos"]

    if args.repos:
        unknown = [r for r in args.repos if r not in all_repos]
        if unknown:
            print(f"Error: unknown repo(s) not in {args.policy}: {', '.join(unknown)}", file=sys.stderr)
            return 2
        target_names = args.repos
    else:
        target_names = list(all_repos.keys())

    apply_mode = bool(args.apply)
    overall_ok = True

    for repo_name in target_names:
        ok, notes = check_and_sync_repo(
            org,
            repo_name,
            all_repos[repo_name],
            policy,
            apply=apply_mode,
            dry_run=bool(args.dry_run),
        )
        status_label = "PASS" if ok else ("DRIFT" if not apply_mode or args.dry_run else "FAIL")
        print(f"[{status_label}] {org}/{repo_name}")
        for note in notes:
            print(f"  - {note}")
        if not ok:
            overall_ok = False

    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
