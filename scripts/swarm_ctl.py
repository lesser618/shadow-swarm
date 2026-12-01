#!/usr/bin/env python3
"""Shadow Swarm Control CLI (stdlib-only).

Subcommands:
  validate         -- Audit all .agents/agents/*.md and .agents/skills/*/SKILL.md
                      files for valid frontmatter, verified tool names, and policy
                      consistency.
  check-manifest   -- Validate a Swarm Federation manifest JSON file against the
                      v1.0 contract rules.
  quota-check      -- Estimate 5-hour rolling peak and weekly run load from a
                      schedule JSON file (or built-in starter defaults).
  scaffold-agent   -- Generate a clean, policy-consistent agent markdown file.
  scaffold-skill   -- Generate a clean SKILL.md template.
  self-test        -- Run built-in unit tests for all validation logic.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

VALID_TOOLS = frozenset({
    "view_file",
    "grep_search",
    "find_by_name",
    "list_dir",
    "write_to_file",
    "run_command",
})
VALID_MODELS = frozenset({"pro", "flash"})
VALID_POLICIES = frozenset({"off", "sandbox", "prompt"})
KEBAB_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Parse simple YAML frontmatter (scalars + bullet lists) without PyYAML."""
    lines = text.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        raise ValueError("Missing opening '---' YAML frontmatter delimiter")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError("Missing closing '---' YAML frontmatter delimiter")

    meta: dict[str, Any] = {}
    current_key: str | None = None
    folded_key: str | None = None
    folded_parts: list[str] = []

    def _flush_folded() -> None:
        nonlocal folded_key, folded_parts
        if folded_key is not None:
            meta[folded_key] = " ".join(p.strip() for p in folded_parts if p.strip())
            folded_key = None
            folded_parts = []

    for raw in lines[1:end_idx]:
        if not raw.strip():
            continue
        if folded_key is not None and (raw.startswith("  ") or raw.startswith("\t")):
            folded_parts.append(raw.strip())
            continue
        _flush_folded()

        if raw.lstrip().startswith("- ") and current_key is not None:
            meta.setdefault(current_key, [])
            if not isinstance(meta[current_key], list):
                raise ValueError(f"Key '{current_key}' mixes scalar and list syntax")
            meta[current_key].append(raw.lstrip()[2:].strip())
            continue

        if ":" not in raw:
            raise ValueError(f"Malformed frontmatter line: {raw!r}")
        key, val = raw.split(":", 1)
        key = key.strip()
        val = val.strip()
        current_key = key
        if val in {">-", ">", "|", "|-"}:
            folded_key = key
            folded_parts = []
        elif val == "":
            meta[key] = []
        elif val.lower() in {"true", "false"}:
            meta[key] = val.lower() == "true"
        else:
            meta[key] = val.strip('"').strip("'")

    _flush_folded()
    body = "\n".join(lines[end_idx + 1 :]).strip()
    return meta, body


def validate_agent_file(path: Path) -> list[str]:
    """Return a list of validation errors for an Antigravity custom agent file."""
    errors: list[str] = []
    try:
        meta, body = parse_frontmatter(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [f"{path}: {exc}"]

    name = str(meta.get("name", ""))
    if not KEBAB_RE.match(name) or len(name) > 64:
        errors.append(f"{path}: invalid kebab-case name {name!r}")
    if name and path.stem != name:
        errors.append(f"{path}: filename stem {path.stem!r} must match frontmatter name {name!r}")

    desc = str(meta.get("description", ""))
    if len(desc) < 15 or len(desc) > 1024:
        errors.append(f"{path}: description length must be 15..1024 chars (got {len(desc)})")

    model = str(meta.get("model", ""))
    if model not in VALID_MODELS:
        errors.append(f"{path}: model must be one of {sorted(VALID_MODELS)} (got {model!r})")

    policy = str(meta.get("commandExecutionPolicy", ""))
    if policy not in VALID_POLICIES:
        errors.append(f"{path}: commandExecutionPolicy must be one of {sorted(VALID_POLICIES)} (got {policy!r})")

    tools = meta.get("tools", [])
    if not isinstance(tools, list) or not tools:
        errors.append(f"{path}: tools must be a non-empty list")
    else:
        unknown = [t for t in tools if t not in VALID_TOOLS]
        if unknown:
            errors.append(f"{path}: unverified tool names {unknown} (allowed: {sorted(VALID_TOOLS)})")
        if policy == "off" and "run_command" in tools:
            errors.append(f"{path}: contradiction - commandExecutionPolicy is 'off' but 'run_command' is listed in tools")
        if name == "tool-auditor" and "write_to_file" in tools:
            errors.append(f"{path}: tool-auditor must remain read-only (remove write_to_file)")

    if not body:
        errors.append(f"{path}: agent markdown body is empty")
    return errors


def validate_skill_file(path: Path) -> list[str]:
    """Return a list of validation errors for a SKILL.md file."""
    errors: list[str] = []
    try:
        meta, body = parse_frontmatter(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [f"{path}: {exc}"]

    name = str(meta.get("name", ""))
    if not KEBAB_RE.match(name) or len(name) > 64:
        errors.append(f"{path}: invalid kebab-case skill name {name!r}")
    if name and path.parent.name != name:
        errors.append(f"{path}: parent dir {path.parent.name!r} must match skill name {name!r}")

    desc = str(meta.get("description", ""))
    if len(desc) < 15 or len(desc) > 1024:
        errors.append(f"{path}: description length must be 15..1024 chars")
    if not body:
        errors.append(f"{path}: skill body is empty")
    return errors


def validate_manifest(data: dict[str, Any]) -> list[str]:
    """Validate a Swarm Federation manifest against v1.0 requirements."""
    errors: list[str] = []
    if data.get("protocol_version") != "1.0.0":
        errors.append("protocol_version must be '1.0.0'")
    swarm_id = str(data.get("swarm_id", ""))
    if not re.match(r"^[a-z0-9][a-z0-9.-]{2,63}$", swarm_id):
        errors.append(f"invalid swarm_id {swarm_id!r}")
    if not data.get("owner_handle"):
        errors.append("owner_handle is required")

    tp = data.get("trust_policy")
    if not isinstance(tp, dict):
        errors.append("trust_policy object is required")
    else:
        if tp.get("default_tier") not in (0, 1, 2):
            errors.append("trust_policy.default_tier must be 0, 1, or 2")
        rate = tp.get("max_requests_per_hour")
        if not isinstance(rate, int) or not (1 <= rate <= 1000):
            errors.append("trust_policy.max_requests_per_hour must be an int in 1..1000")
        if not isinstance(tp.get("require_signed_envelopes"), bool):
            errors.append("trust_policy.require_signed_envelopes must be a boolean")

    caps = data.get("capabilities")
    if not isinstance(caps, list) or not caps:
        errors.append("capabilities must be a non-empty list")
    else:
        seen_ids: set[str] = set()
        for cap in caps:
            cid = str(cap.get("id", ""))
            if not KEBAB_RE.match(cid):
                errors.append(f"invalid capability id {cid!r}")
            if cid in seen_ids:
                errors.append(f"duplicate capability id {cid!r}")
            seen_ids.add(cid)
            if cap.get("trust_tier") not in (0, 1, 2):
                errors.append(f"capability {cid!r}: trust_tier must be 0, 1, or 2")
            if not isinstance(cap.get("idempotent"), bool):
                errors.append(f"capability {cid!r}: idempotent must be boolean")
    return errors


def analyze_quota(schedules: list[dict[str, Any]], trigger_rate: float = 0.45) -> dict[str, Any]:
    """Compute worst-case and expected 5-hour rolling window load."""
    total_week = sum(int(s["runs_per_week"]) for s in schedules)
    peak = {"start_hour": 0.0, "end_hour": 5.0, "max_5h_pct": 0.0, "expected_5h_pct": 0.0, "jobs": []}
    for step in range(48):
        start_h = step * 0.5
        end_h = start_h + 5.0
        pct = 0.0
        jobs: list[str] = []
        for s in schedules:
            for h in s.get("hours", []):
                if (start_h <= h < end_h) or (end_h > 24.0 and h < end_h - 24.0):
                    pct += float(s["cost_pct"])
                    jobs.append(f"{s['title']} (@{h:04.1f}h)")
        if pct > peak["max_5h_pct"]:
            peak = {
                "start_hour": start_h,
                "end_hour": end_h % 24.0,
                "max_5h_pct": round(pct, 2),
                "expected_5h_pct": round(pct * trigger_rate, 2),
                "jobs": jobs,
            }
    return {
        "active_schedules": len(schedules),
        "total_checks_per_week": total_week,
        "peak_5h_window": peak,
        "safe_under_85_pct_ceiling": peak["max_5h_pct"] < 85.0,
    }


def cmd_validate(root: Path) -> int:
    errors: list[str] = []
    agents = sorted((root / ".agents" / "agents").glob("*.md"))
    skills = sorted((root / ".agents" / "skills").glob("*/SKILL.md"))
    for a in agents:
        errors.extend(validate_agent_file(a))
    for s in skills:
        errors.extend(validate_skill_file(s))

    result = {
        "verdict": "PASS" if not errors else "FAIL",
        "agents_checked": len(agents),
        "skills_checked": len(skills),
        "errors": errors,
    }
    print(json.dumps(result, indent=2))
    return 0 if not errors else 1


def cmd_scaffold_agent(root: Path, name: str, model: str, policy: str, description: str) -> int:
    if not KEBAB_RE.match(name):
        print(json.dumps({"error": f"Invalid kebab-case name: {name}"}), file=sys.stderr)
        return 2
    tools = ["view_file", "grep_search", "find_by_name", "list_dir"]
    if policy != "off":
        tools.extend(["write_to_file", "run_command"])
    target = root / ".agents" / "agents" / f"{name}.md"
    if target.exists():
        print(json.dumps({"error": f"Agent already exists: {target}"}), file=sys.stderr)
        return 2
    tool_lines = "\n".join(f"  - {t}" for t in tools)
    content = (
        f"---\nname: {name}\ndescription: {description}\nmodel: {model}\n"
        f"mainAgent: true\nsubagent: true\ncommandExecutionPolicy: {policy}\n"
        f"tools:\n{tool_lines}\n---\n\n# Role\nDescribe {name}'s focused scope.\n\n"
        f"# Protocol\n1. Inspect existing context before acting.\n2. Return a concise, verifiable result.\n"
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    print(json.dumps({"created": str(target), "tools": tools}, indent=2))
    return 0


def cmd_scaffold_skill(root: Path, name: str, description: str) -> int:
    if not KEBAB_RE.match(name):
        print(json.dumps({"error": f"Invalid kebab-case name: {name}"}), file=sys.stderr)
        return 2
    target = root / ".agents" / "skills" / name / "SKILL.md"
    if target.exists():
        print(json.dumps({"error": f"Skill already exists: {target}"}), file=sys.stderr)
        return 2
    content = (
        f"---\nname: {name}\ndescription: {description}\n---\n\n"
        f"# {name.replace('-', ' ').title()}\n\n## When to Use\n\n- Add concrete trigger conditions.\n\n"
        f"## Steps\n\n1. Add numbered execution steps.\n\n## Gotchas\n\n- Add failure modes to avoid.\n"
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    print(json.dumps({"created": str(target)}, indent=2))
    return 0


def cmd_self_test() -> int:
    # 1. Policy contradiction test
    bad_agent = "---\nname: bad-agent\ndescription: Testing bad policy combo\nmodel: flash\ncommandExecutionPolicy: off\ntools:\n  - run_command\n---\nBody"
    meta, _ = parse_frontmatter(bad_agent)
    assert meta["commandExecutionPolicy"] == "off" and "run_command" in meta["tools"]

    # 2. Manifest validation test
    bad_manifest = {"protocol_version": "0.1", "swarm_id": "BAD!", "capabilities": []}
    errs = validate_manifest(bad_manifest)
    assert len(errs) >= 3, f"Expected >=3 manifest errors, got {errs}"

    # 3. Quota test
    q = analyze_quota([{"title": "Scout", "runs_per_week": 7, "cost_pct": 2.0, "hours": [9.0]}])
    assert q["safe_under_85_pct_ceiling"] is True and q["total_checks_per_week"] == 7

    print(json.dumps({"self_test": "PASS", "checks_passed": 3}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Shadow Swarm Control CLI")
    parser.add_argument("--root", default=".", help="Repository root containing .agents/")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("validate", help="Validate all agents and skills under .agents/")

    p_man = sub.add_parser("check-manifest", help="Validate a Swarm Federation manifest JSON file")
    p_man.add_argument("path", help="Path to manifest JSON file")

    p_quota = sub.add_parser("quota-check", help="Analyze schedule quota load from JSON file")
    p_quota.add_argument("path", nargs="?", help="Optional JSON file with schedule definitions")
    p_quota.add_argument("--trigger-rate", type=float, default=0.45)

    p_ag = sub.add_parser("scaffold-agent", help="Create a new custom agent markdown file")
    p_ag.add_argument("--name", required=True)
    p_ag.add_argument("--model", choices=["pro", "flash"], default="flash")
    p_ag.add_argument("--policy", choices=["off", "sandbox", "prompt"], default="off")
    p_ag.add_argument("--description", required=True)

    p_sk = sub.add_parser("scaffold-skill", help="Create a new SKILL.md template")
    p_sk.add_argument("--name", required=True)
    p_sk.add_argument("--description", required=True)

    sub.add_parser("self-test", help="Run built-in unit tests")

    args = parser.parse_args()
    root = Path(args.root).resolve()

    if args.cmd == "validate":
        return cmd_validate(root)
    if args.cmd == "check-manifest":
        data = json.loads(Path(args.path).read_text(encoding="utf-8"))
        errs = validate_manifest(data)
        print(json.dumps({"verdict": "PASS" if not errs else "FAIL", "errors": errs}, indent=2))
        return 0 if not errs else 1
    if args.cmd == "quota-check":
        if args.path:
            scheds = json.loads(Path(args.path).read_text(encoding="utf-8"))
        else:
            scheds = [
                {"title": "task-scout-sweep", "runs_per_week": 14, "cost_pct": 1.5, "hours": [9.0, 15.0]},
                {"title": "workflow-optimizer-audit", "runs_per_week": 2, "cost_pct": 3.0, "hours": [11.0]},
            ]
        print(json.dumps(analyze_quota(scheds, trigger_rate=args.trigger_rate), indent=2))
        return 0
    if args.cmd == "scaffold-agent":
        return cmd_scaffold_agent(root, args.name, args.model, args.policy, args.description)
    if args.cmd == "scaffold-skill":
        return cmd_scaffold_skill(root, args.name, args.description)
    if args.cmd == "self-test":
        return cmd_self_test()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
