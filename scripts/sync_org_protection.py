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
import urllib.parse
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


RELEASE_PLEASE_WORKFLOWS = {"release-please.yaml", "release-please.yml"}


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


def gh_graphql(query: str, variables: dict[str, Any] | None = None) -> tuple[bool, Any]:
    """Call `gh api graphql --input -` and return (ok, data_or_error)."""
    payload: dict[str, Any] = {"query": query}
    if variables:
        payload["variables"] = variables
    proc = subprocess.run(
        ["gh", "api", "graphql", "--input", "-"],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
    )
    raw = proc.stdout.strip()
    if proc.returncode != 0 and not raw:
        return False, proc.stderr.strip() or f"exit {proc.returncode}"
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return False, raw or proc.stderr.strip()
    if parsed.get("errors"):
        return False, parsed["errors"]
    return True, parsed.get("data") or {}


def sync_org_projects(
    org: str,
    policy: dict[str, Any],
    *,
    apply: bool,
    dry_run: bool,
) -> tuple[bool, list[str]]:
    """Audit (and optionally converge) open GitHub Project V2 Status and Priority schemas."""
    schema = policy.get("project_schema") or {}
    proj_nums: list[int] = list(schema.get("projects") or [])
    want_status: list[str] = list(schema.get("status_options") or [])
    want_priority: list[str] = list(schema.get("priority_options") or [])
    if not want_status and not want_priority:
        return True, []

    q_list = """
    query($org: String!) {
      organization(login: $org) {
        projectsV2(first: 50, query: "is:open") {
          nodes {
            id
            number
            title
            closed
            fields(first: 50) {
              nodes {
                ... on ProjectV2SingleSelectField {
                  id
                  name
                  options { id name color description }
                }
              }
            }
          }
        }
      }
    }
    """
    m_upd = """
    mutation($fid: ID!, $opts: [ProjectV2SingleSelectFieldOptionInput!]!) {
      updateProjectV2Field(input: {fieldId: $fid, singleSelectOptions: $opts}) {
        projectV2Field { ... on ProjectV2SingleSelectField { id name } }
      }
    }
    """
    m_cre = """
    mutation($pid: ID!, $name: String!, $opts: [ProjectV2SingleSelectFieldOptionInput!]!) {
      createProjectV2Field(input: {projectId: $pid, dataType: SINGLE_SELECT, name: $name, singleSelectOptions: $opts}) {
        projectV2Field { ... on ProjectV2SingleSelectField { id name } }
      }
    }
    """
    status_defaults = {
        "Todo": ("GRAY", "Backlog / not yet ready for pickup"),
        "Ready": ("BLUE", "Spec complete, unblocked, and eligible for pickup"),
        "In Progress": ("YELLOW", "Actively being worked on"),
        "In Review": ("PURPLE", "PR open and awaiting human review / merge"),
        "Done": ("GREEN", "Completed and merged"),
    }
    priority_defaults = {
        "P0": ("RED", "Critical / live blocker / CI broken"),
        "P1": ("ORANGE", "Active sprint / critical path"),
        "P2": ("YELLOW", "Planned next / Horizon 1 / Phase 2"),
        "P3": ("GRAY", "Long-term / Parked / Optional"),
    }

    ok, data = gh_graphql(q_list, {"org": org})
    if not ok:
        msg = json.dumps(data) if not isinstance(data, str) else data
        if "INSUFFICIENT_SCOPES" in msg or "Resource not accessible" in msg:
            return True, ["WARN Projects V2 audit skipped (token lacks project scope)"]
        return False, [f"ERROR Projects V2 GraphQL: {msg}"]

    raw_nodes = (((data.get("organization") or {}).get("projectsV2") or {}).get("nodes") or [])
    projects = [
        p for p in raw_nodes
        if isinstance(p, dict) and not p.get("closed", False) and (not proj_nums or p.get("number") in proj_nums)
    ]

    drifted = False
    failed = False
    notes: list[str] = []

    for proj in sorted(projects, key=lambda x: int(x.get("number", 0))):
        num = proj.get("number")
        fields_by_name = {
            f["name"]: f
            for f in ((proj.get("fields") or {}).get("nodes") or [])
            if isinstance(f, dict) and f.get("name")
        }

        for fname, want_names, defaults_map in (
            ("Status", want_status, status_defaults),
            ("Priority", want_priority, priority_defaults),
        ):
            if not want_names:
                continue
            live_f = fields_by_name.get(fname)
            if live_f is None:
                drifted = True
                opts = [
                    {"name": n, "color": defaults_map.get(n, ("GRAY", ""))[0], "description": defaults_map.get(n, ("GRAY", ""))[1]}
                    for n in want_names
                ]
                if not apply:
                    notes.append(f"DRIFT Project #{num} missing {fname} field")
                elif dry_run:
                    notes.append(f"DRY-RUN createProjectV2Field Project #{num} ({fname})")
                else:
                    mok, mres = gh_graphql(m_cre, {"pid": proj["id"], "name": fname, "opts": opts})
                    if mok:
                        notes.append(f"CREATED Project #{num} {fname} field")
                    else:
                        failed = True
                        notes.append(f"ERROR creating Project #{num} {fname}: {mres}")
                continue

            live_opts = live_f.get("options") or []
            live_names = [o.get("name") for o in live_opts]
            if live_names != want_names:
                drifted = True
                by_opt_name = {o.get("name"): o for o in live_opts}
                opts = []
                for n in want_names:
                    existing = by_opt_name.get(n)
                    dcol, ddesc = defaults_map.get(n, ("GRAY", ""))
                    if existing is not None:
                        opts.append({
                            "id": existing["id"],
                            "name": n,
                            "color": existing.get("color") or dcol,
                            "description": existing.get("description") or ddesc,
                        })
                    else:
                        opts.append({"name": n, "color": dcol, "description": ddesc})
                if not apply:
                    notes.append(f"DRIFT Project #{num} {fname} options {live_names} != {want_names}")
                elif dry_run:
                    notes.append(f"DRY-RUN updateProjectV2Field Project #{num} ({fname}: {live_names} -> {want_names})")
                else:
                    mok, mres = gh_graphql(m_upd, {"fid": live_f["id"], "opts": opts})
                    if mok:
                        notes.append(f"UPDATED Project #{num} {fname} options -> {want_names}")
                    else:
                        failed = True
                        notes.append(f"ERROR updating Project #{num} {fname}: {mres}")

    ok = (not failed) if (apply and not dry_run) else (not drifted and not failed)
    return ok, notes


def load_policy(path: Path) -> dict[str, Any]:
    """Load and minimally validate org-policy.json."""
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "defaults" not in data or "rulesets" not in data:
        raise ValueError(f"Invalid policy structure in {path}")
    return data


def load_overrides(path: Path | None) -> dict[str, dict[str, Any]]:
    """Load optional per-repo override JSON ({'repos': {'name': {...}}} or {'name': {...}})."""
    if path is None:
        return {}
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid overrides structure in {path}")
    repos = data.get("repos") if isinstance(data.get("repos"), dict) else data
    return {str(k): v for k, v in repos.items() if isinstance(v, dict)}


def list_org_repos(org: str) -> list[dict[str, Any]]:
    """Discover non-archived repositories in an organization via paginated REST API."""
    repos: list[dict[str, Any]] = []
    page = 1
    while True:
        st, resp = gh_api(f"/orgs/{org}/repos?per_page=100&page={page}")
        if st != 200 or not isinstance(resp, list):
            raise GhApiError(st, f"GET /orgs/{org}/repos failed", resp)
        repos.extend(item for item in resp if isinstance(item, dict) and not item.get("archived", False))
        if len(resp) < 100:
            break
        page += 1
    return sorted(repos, key=lambda r: str(r.get("name", "")))


def build_desired_actions_permissions(
    policy: dict[str, Any], repo_cfg: dict[str, Any]
) -> dict[str, Any]:
    """Return the Actions token policy for one repo.

    GitHub has a single switch for "create and approve pull requests", and release-please
    cannot open its release PR without it, so only repos with that workflow get it.
    """
    desired = dict(policy["defaults"]["actions_permissions"])
    if repo_cfg.get("release_please", False):
        desired["can_approve_pull_request_reviews"] = True
    return desired


def discover_repo_cfg(
    org: str,
    repo_name: str,
    repo_data: dict[str, Any],
    policy: dict[str, Any],
    override_cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Infer project-agnostic repo governance config from GitHub metadata and optional overrides."""
    defaults = policy["defaults"]
    visibility = str(repo_data.get("visibility") or ("private" if repo_data.get("private") else "public"))
    default_branch = str(repo_data.get("default_branch") or "main")
    is_empty = int(repo_data.get("size") or 0) == 0

    cfg: dict[str, Any] = {
        "visibility": visibility,
        "default_branch": default_branch,
        "empty": is_empty,
        "push_hygiene": (visibility == "private" and not is_empty),
        "codeowners_gate": False,
        "require_code_owner_review": False,
        "expect_codeowners": False,
        "required_checks": [],
        "release_please": False,
        "properties": {},
    }

    if not is_empty:
        co_st, _ = gh_api(f"/repos/{org}/{repo_name}/codeowners/errors")
        if co_st != 404:
            cfg["codeowners_gate"] = True
            cfg["require_code_owner_review"] = True
            cfg["expect_codeowners"] = True

        wf_st, wf_resp = gh_api(f"/repos/{org}/{repo_name}/contents/.github/workflows")
        wf_names = (
            {str(item.get("name")) for item in wf_resp if isinstance(item, dict)}
            if wf_st == 200 and isinstance(wf_resp, list)
            else set()
        )
        cfg["release_please"] = bool(RELEASE_PLEASE_WORKFLOWS & wf_names)
        gov_wf = str(defaults.get("governance_workflow") or "governance-check.yaml")
        gov_chk = str(defaults.get("governance_check") or "Governance policy check")
        pg_wf = str(defaults.get("product_gate_workflow") or "product-gate.yaml")
        pg_chk = str(defaults.get("product_gate_check") or "Customer & Outcome check")
        def_ci = str(defaults.get("default_ci_check") or "CI")

        checks: list[str] = []
        if gov_wf in wf_names:
            checks.append(gov_chk)
        else:
            has_ci = "ci.yaml" in wf_names or "ci.yml" in wf_names
            if has_ci:
                # Preserve existing non-product-gate CI check names (e.g. matrix jobs) when already configured.
                live_ci: list[str] = []
                rs_st, rs_list = gh_api(f"/repos/{org}/{repo_name}/rulesets")
                if rs_st == 200 and isinstance(rs_list, list):
                    dbp = next((r for r in rs_list if r.get("name") == "default-branch-protection"), None)
                    if dbp and dbp.get("id"):
                        dst, det = gh_api(f"/repos/{org}/{repo_name}/rulesets/{dbp['id']}")
                        if dst == 200 and isinstance(det, dict):
                            for rule in det.get("rules", []):
                                if rule.get("type") == "required_status_checks":
                                    live_ci = [
                                        str(c.get("context"))
                                        for c in (rule.get("parameters") or {}).get("required_status_checks") or []
                                        if c.get("context") and c.get("context") != pg_chk
                                    ]
                checks.extend(live_ci if live_ci else [def_ci])
            if pg_wf in wf_names:
                checks.append(pg_chk)
        cfg["required_checks"] = checks

    if override_cfg:
        for k, v in override_cfg.items():
            if k == "properties" and isinstance(v, dict):
                cfg["properties"] = {**cfg["properties"], **v}
            else:
                cfg[k] = v
    return cfg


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


def _stringify_property_value(value: Any) -> str:
    """Stringify custom property values consistently for GitHub's API."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _desired_org_property_payload(cfg: dict[str, Any]) -> dict[str, Any]:
    """Build a PUT /orgs/{org}/properties/schema/{name} payload."""
    payload: dict[str, Any] = {
        "value_type": str(cfg["value_type"]),
        "required": bool(cfg.get("required", False)),
        "values_editable_by": str(cfg.get("values_editable_by", "org_actors")),
    }
    if "default_value" in cfg and cfg["default_value"] is not None:
        payload["default_value"] = _stringify_property_value(cfg["default_value"])
    if cfg.get("description") is not None:
        payload["description"] = str(cfg["description"])
    if "allowed_values" in cfg and cfg["allowed_values"] is not None:
        payload["allowed_values"] = [str(v) for v in cfg["allowed_values"]]
    return payload


def _org_property_diffs(desired: dict[str, Any], live: dict[str, Any]) -> list[str]:
    """Return field-level differences between a desired and live org custom property."""
    diffs: list[str] = []
    for key in ("value_type", "required", "values_editable_by", "description"):
        if key not in desired:
            continue
        if live.get(key) != desired[key]:
            diffs.append(f"{key}: {live.get(key)!r}->{desired[key]!r}")
    if "default_value" in desired:
        live_def = (
            _stringify_property_value(live["default_value"])
            if live.get("default_value") is not None
            else None
        )
        if live_def != desired["default_value"]:
            diffs.append(f"default_value: {live_def!r}->{desired['default_value']!r}")
    if "allowed_values" in desired:
        live_vals = live.get("allowed_values")
        if live_vals != desired["allowed_values"]:
            diffs.append(f"allowed_values: {live_vals}->{desired['allowed_values']}")
    return diffs


def sync_org_custom_properties(
    org: str,
    policy: dict[str, Any],
    *,
    apply: bool,
    dry_run: bool,
) -> tuple[bool, list[str]]:
    """Audit (and optionally converge) organization custom property schema."""
    schema = policy.get("custom_properties_schema") or {}
    if not schema:
        return True, []

    st, live_list = gh_api(f"/orgs/{org}/properties/schema")
    if st != 200 or not isinstance(live_list, list):
        return False, [f"ERROR GET /orgs/{org}/properties/schema HTTP {st}: {live_list}"]

    live_by_name = {
        str(item["property_name"]): item
        for item in live_list
        if isinstance(item, dict) and item.get("property_name")
    }
    drifted = False
    failed = False
    notes: list[str] = []

    for prop_name, prop_cfg in schema.items():
        desired = _desired_org_property_payload(prop_cfg)
        encoded_name = urllib.parse.quote(prop_name, safe="")
        live = live_by_name.get(prop_name)
        if live is None:
            drifted = True
            if not apply:
                notes.append(f"DRIFT missing org property {prop_name}")
            elif dry_run:
                notes.append(f"DRY-RUN PUT /orgs/{org}/properties/schema/{encoded_name} ({prop_name})")
            else:
                pst, presp = gh_api(
                    f"/orgs/{org}/properties/schema/{encoded_name}",
                    method="PUT",
                    payload=desired,
                )
                if pst in (200, 201):
                    notes.append(f"CREATED org property {prop_name}")
                else:
                    failed = True
                    notes.append(f"ERROR PUT org property {prop_name} HTTP {pst}: {presp}")
            continue

        diffs = _org_property_diffs(desired, live)
        if diffs:
            drifted = True
            diff_str = ", ".join(diffs)
            if not apply:
                notes.append(f"DRIFT org property {prop_name} ({diff_str})")
            elif dry_run:
                notes.append(
                    f"DRY-RUN PUT /orgs/{org}/properties/schema/{encoded_name} ({prop_name}: {diff_str})"
                )
            else:
                pst, presp = gh_api(
                    f"/orgs/{org}/properties/schema/{encoded_name}",
                    method="PUT",
                    payload=desired,
                )
                if pst in (200, 201):
                    notes.append(f"UPDATED org property {prop_name} ({diff_str})")
                else:
                    failed = True
                    notes.append(f"ERROR PUT org property {prop_name} HTTP {pst}: {presp}")

    ok = (not failed) if (apply and not dry_run) else (not drifted and not failed)
    return ok, notes


def _sync_repo_custom_properties(
    org: str,
    repo_name: str,
    repo_cfg: dict[str, Any],
    policy: dict[str, Any],
    *,
    apply: bool,
    dry_run: bool,
) -> tuple[bool, bool, list[str]]:
    """Audit or converge per-repo custom property values against custom_properties_schema."""
    schema = policy.get("custom_properties_schema") or {}
    raw_props = repo_cfg.get("properties") or {}
    desired_props = {
        k: _stringify_property_value(v)
        for k, v in raw_props.items()
        if k in schema and v is not None
    }
    if not desired_props:
        return False, False, []

    st, live_list = gh_api(f"/repos/{org}/{repo_name}/properties/values")
    if st != 200 or not isinstance(live_list, list):
        return False, True, [f"ERROR GET properties/values HTTP {st}: {live_list}"]

    live_map = {
        str(item["property_name"]): (
            _stringify_property_value(item["value"]) if item.get("value") is not None else None
        )
        for item in live_list
        if isinstance(item, dict) and item.get("property_name")
    }
    prop_diffs = {
        k: (live_map.get(k), dv)
        for k, dv in desired_props.items()
        if live_map.get(k) != dv
    }
    if not prop_diffs:
        return False, False, []

    summary = ", ".join(f"{k}: {lv}->{dv}" for k, (lv, dv) in prop_diffs.items())
    if not apply:
        return True, False, [f"DRIFT custom_properties ({summary})"]
    if dry_run:
        return True, False, [f"DRY-RUN PATCH /orgs/{org}/properties/values ({repo_name}: {summary})"]

    payload = {
        "repository_names": [repo_name],
        "properties": [{"property_name": k, "value": dv} for k, (_, dv) in prop_diffs.items()],
    }
    pst, presp = gh_api(f"/orgs/{org}/properties/values", method="PATCH", payload=payload)
    if pst in (200, 204):
        return True, False, [f"FIXED custom_properties ({summary})"]
    return True, True, [f"ERROR PATCH properties/values HTTP {pst}: {presp}"]


def _fetch_repo_labels(org: str, repo_name: str) -> tuple[bool, list[dict[str, Any]] | str]:
    """Fetch all labels for a repository via paginated GET /repos/{org}/{repo}/labels."""
    labels: list[dict[str, Any]] = []
    page = 1
    while True:
        st, resp = gh_api(f"/repos/{org}/{repo_name}/labels?per_page=100&page={page}")
        if st != 200 or not isinstance(resp, list):
            return False, f"HTTP {st}: {resp}"
        labels.extend(item for item in resp if isinstance(item, dict))
        if len(resp) < 100:
            break
        page += 1
    return True, labels


def _sync_repo_labels(
    org: str,
    repo_name: str,
    policy: dict[str, Any],
    *,
    apply: bool,
    dry_run: bool,
) -> tuple[bool, bool, list[str]]:
    """Non-destructively upsert standard_labels on a non-empty repository."""
    standard_labels = policy.get("standard_labels") or {}
    if not standard_labels:
        return False, False, []

    ok, fetched = _fetch_repo_labels(org, repo_name)
    if not ok or not isinstance(fetched, list):
        return False, True, [f"ERROR GET labels {fetched}"]

    live_by_lower = {
        str(item["name"]).lower(): item
        for item in fetched
        if item.get("name")
    }
    drifted = False
    failed = False
    notes: list[str] = []

    for label_name, cfg in standard_labels.items():
        desired_color = str(cfg.get("color", "")).lstrip("#").lower()
        desired_desc = str(cfg.get("description", ""))
        live = live_by_lower.get(label_name.lower())

        if live is None:
            drifted = True
            if not apply:
                notes.append(f"DRIFT missing label {label_name}")
            elif dry_run:
                notes.append(f"DRY-RUN POST /repos/{org}/{repo_name}/labels ({label_name})")
            else:
                pst, presp = gh_api(
                    f"/repos/{org}/{repo_name}/labels",
                    method="POST",
                    payload={"name": label_name, "color": desired_color, "description": desired_desc},
                )
                if pst in (200, 201):
                    notes.append(f"CREATED label {label_name}")
                else:
                    failed = True
                    notes.append(f"ERROR POST label {label_name} HTTP {pst}: {presp}")
            continue

        live_name = str(live.get("name", label_name))
        live_color = str(live.get("color", "")).lstrip("#").lower()
        live_desc = str(live.get("description") or "")
        diffs: list[str] = []
        if live_name != label_name:
            diffs.append(f"name: {live_name!r}->{label_name!r}")
        if live_color != desired_color:
            diffs.append(f"color: {live_color!r}->{desired_color!r}")
        if live_desc != desired_desc:
            diffs.append(f"description: {live_desc!r}->{desired_desc!r}")
        if not diffs:
            continue

        drifted = True
        diff_str = ", ".join(diffs)
        encoded_name = urllib.parse.quote(live_name, safe="")
        if not apply:
            notes.append(f"DRIFT label {label_name} ({diff_str})")
        elif dry_run:
            notes.append(
                f"DRY-RUN PATCH /repos/{org}/{repo_name}/labels/{encoded_name} ({label_name}: {diff_str})"
            )
        else:
            pst, presp = gh_api(
                f"/repos/{org}/{repo_name}/labels/{encoded_name}",
                method="PATCH",
                payload={"new_name": label_name, "color": desired_color, "description": desired_desc},
            )
            if pst in (200, 201):
                notes.append(f"UPDATED label {label_name} ({diff_str})")
            else:
                failed = True
                notes.append(f"ERROR PATCH label {label_name} HTTP {pst}: {presp}")

    return drifted, failed, notes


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
    desired_actions = build_desired_actions_permissions(policy, repo_cfg)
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

    # 3b. Per-repo custom property values (runs on all repos including empty)
    cp_drifted, cp_failed, cp_notes = _sync_repo_custom_properties(
        org,
        repo_name,
        repo_cfg,
        policy,
        apply=apply,
        dry_run=dry_run,
    )
    drifted = drifted or cp_drifted
    failed = failed or cp_failed
    notes.extend(cp_notes)

    if is_empty:
        notes.append("SKIP labels/Dependabot/rulesets/CODEOWNERS (empty repository)")
        return ((not failed) if (apply and not dry_run) else (not drifted and not failed), notes)

    # 3c. Non-destructive standard labels upsert (non-empty repos only)
    lbl_drifted, lbl_failed, lbl_notes = _sync_repo_labels(
        org,
        repo_name,
        policy,
        apply=apply,
        dry_run=dry_run,
    )
    drifted = drifted or lbl_drifted
    failed = failed or lbl_failed
    notes.extend(lbl_notes)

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

    # 7. Check whether local .github/ISSUE_TEMPLATE/ masks org-wide templates
    if not is_empty and repo_name != ".github":
        it_st, it_resp = gh_api(f"/repos/{org}/{repo_name}/contents/.github/ISSUE_TEMPLATE")
        if it_st == 200 and isinstance(it_resp, list):
            local_names = {item.get("name") for item in it_resp if isinstance(item, dict)}
            core_org_templates = {"config.yml", "adlc_agent_task.yml", "feature_discovery.yml", "bug_report.yml"}
            missing_org = sorted(core_org_templates - local_names)
            if missing_org:
                notes.append(
                    f"WARN local .github/ISSUE_TEMPLATE/ hides org templates (missing: {', '.join(missing_org)})"
                )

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
    parser.add_argument(
        "--overrides",
        type=Path,
        default=None,
        help="Optional external JSON file with per-repo overrides (kept outside public .github).",
    )
    parser.add_argument(
        "--skip-org-properties",
        action="store_true",
        help="Skip organization-level custom property schema sync.",
    )
    parser.add_argument(
        "--skip-projects",
        action="store_true",
        help="Skip organization-level GitHub Project V2 schema sync.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    policy = load_policy(args.policy)
    org = policy["org"]
    overrides = load_overrides(args.overrides)
    static_repos: dict[str, dict[str, Any]] = policy.get("repos") or {}

    if args.repos:
        target_pairs: list[tuple[str, dict[str, Any] | None]] = []
        for repo_name in args.repos:
            st, rdata = gh_api(f"/repos/{org}/{repo_name}")
            if st != 200 or not isinstance(rdata, dict):
                print(f"Error: GET /repos/{org}/{repo_name} returned HTTP {st}: {rdata}", file=sys.stderr)
                return 2
            target_pairs.append((repo_name, rdata))
    elif static_repos:
        target_pairs = [(name, None) for name in static_repos]
    else:
        target_pairs = [(str(r["name"]), r) for r in list_org_repos(org)]

    apply_mode = bool(args.apply)
    overall_ok = True

    if not args.repos and not args.skip_org_properties:
        org_ok, org_notes = sync_org_custom_properties(
            org,
            policy,
            apply=apply_mode,
            dry_run=bool(args.dry_run),
        )
        org_label = "PASS" if org_ok else ("DRIFT" if not apply_mode or args.dry_run else "FAIL")
        print(f"[{org_label}] {org} (org custom_properties_schema)")
        for note in org_notes:
            print(f"  - {note}")
        if not org_ok:
            overall_ok = False

    if not args.repos and not args.skip_projects:
        proj_ok, proj_notes = sync_org_projects(
            org,
            policy,
            apply=apply_mode,
            dry_run=bool(args.dry_run),
        )
        proj_label = "PASS" if proj_ok else ("DRIFT" if not apply_mode or args.dry_run else "FAIL")
        print(f"[{proj_label}] {org} (org project_schema)")
        for note in proj_notes:
            print(f"  - {note}")
        if not proj_ok:
            overall_ok = False

    for repo_name, repo_data in target_pairs:
        if repo_name in static_repos:
            repo_cfg = dict(static_repos[repo_name])
            if repo_name in overrides:
                repo_cfg.update(overrides[repo_name])
        else:
            assert repo_data is not None
            repo_cfg = discover_repo_cfg(org, repo_name, repo_data, policy, overrides.get(repo_name))
        ok, notes = check_and_sync_repo(
            org,
            repo_name,
            repo_cfg,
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
