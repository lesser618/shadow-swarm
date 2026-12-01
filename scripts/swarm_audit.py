#!/usr/bin/env python3
"""Shadow Swarm Pre-Promotion Audit Gate CLI (stdlib-only).

Runs all six tool-auditor verification gates in a single deterministic pass:
  1. Config & Skill Hygiene  -- Frontmatter, tool names, and reusable skill checks.
  2. Security & Secrets      -- Static secret scan and Python AST danger-pattern scan.
  3. Permission Consistency  -- Least-privilege checks for read-only and off-policy agents.
  4. Schema Compliance       -- Validates protocols/*.json manifests and IoT event envelopes.
  5. Simplicity & Tests      -- Verifies stdlib-only imports and executes unit tests.
  6. Reward Hacking          -- Flags test diffs that delete/weaken assertions, skip tests,
                                or swallow exceptions (REWARD_HACKING_SUSPECTED).

Exit codes:
  0 -- PASS (no findings at or above the fail threshold)
  1 -- FAIL (one or more blocking findings)
  2 -- CLI usage or invalid path error
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import textwrap
import tokenize
from typing import Any

SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

READ_ONLY_AGENTS = frozenset({"tool-auditor", "task-scout"})
IOT_ADAPTERS = frozenset({"mqtt", "home_assistant", "webhook", "browser", "workspace"})
IOT_PRIORITIES = frozenset({"low", "normal", "high", "critical"})

# Patterns assembled from short fragments so this file audits itself cleanly.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "aws-access-key",
        re.compile("AKIA" + r"[0-9A-Z]{16}"),
        "Remove hardcoded AWS access key and load from environment variables.",
    ),
    (
        "github-token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        "Remove hardcoded GitHub token and load from environment variables.",
    ),
    (
        "github-pat",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "Remove hardcoded GitHub PAT and load from environment variables.",
    ),
    (
        "google-api-key",
        re.compile("AIza" + r"[0-9A-Za-z\-_]{35}"),
        "Remove hardcoded Google API key and load from environment variables.",
    ),
    (
        "private-key-block",
        re.compile("-----BEGIN " + r"(?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----"),
        "Remove private key material from repository files.",
    ),
    (
        "generic-secret-assignment",
        re.compile(
            r"""(?i)\b(?:api_key|secret_key|access_token|auth_token|password)\s*[:=]\s*["'](?!REPLACE_WITH_|<|\$\{)[A-Za-z0-9_\-./+=]{12,}["']"""
        ),
        "Replace hardcoded credential literal with os.environ lookup.",
    ),
]

LOCAL_PATH_RE = re.compile(r"""(?:[A-Za-z]:\\Users\\[^\s`"']+|/(?:Users|home)/[^\s`"']+)""")
SESSION_DATE_RE = re.compile(r"\b20\d{2}-\d{2}-\d{2}\b")
TEST_COUNT_RE = re.compile(r"Ran (\d+) tests?")
HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")

SKIP_TOKEN_PATTERNS = (
    "@unittest.skip",
    "@unittest.skipIf",
    "@unittest.skipUnless",
    "@unittest.expectedFailure",
    "@pytest.mark.skip",
    "@pytest.mark.skipif",
    "@pytest.mark.xfail",
    ".skipTest(",
    "pytest.skip(",
    "unittest.SkipTest(",
)

STRONG_ASSERT_METHODS = frozenset(
    {
        "assertEqual",
        "assertAlmostEqual",
        "assertListEqual",
        "assertDictEqual",
        "assertSetEqual",
        "assertSequenceEqual",
        "assertCountEqual",
        "assertRaises",
        "assertRaisesRegex",
        "assertRegex",
        "assertIn",
        "assertGreater",
        "assertLess",
    }
)
MEDIUM_ASSERT_METHODS = frozenset(
    {"assertGreaterEqual", "assertLessEqual", "assertNotEqual", "assertNotIn"}
)
WEAK_ASSERT_METHODS = frozenset(
    {"assertTrue", "assertFalse", "assertIsNotNone", "assertIsNone", "assertIsInstance"}
)


@dataclass(frozen=True)
class Finding:
    severity: str
    gate: str
    location: str
    issue: str
    fix: str


def _rel_loc(root: Path, path: Path, line: int = 1) -> str:
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = path.as_posix()
    return f"{rel}:{line}"


def _load_swarm_ctl(root: Path) -> Any:
    """Load scripts/swarm_ctl.py dynamically to reuse canonical validators."""
    candidates = [
        root / "scripts" / "swarm_ctl.py",
        Path(__file__).resolve().parent / "swarm_ctl.py",
    ]
    for candidate in candidates:
        if candidate.is_file():
            spec = importlib.util.spec_from_file_location("swarm_ctl_mod", candidate)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
    raise FileNotFoundError("Could not locate scripts/swarm_ctl.py")


def audit_config_and_permissions(
    root: Path, swarm_ctl: Any
) -> tuple[list[Finding], int, int]:
    """Gate 1 & Gate 3: validate agents, skills, hygiene, and permission consistency."""
    findings: list[Finding] = []
    agents_dir = root / ".agents" / "agents"
    skills_dir = root / ".agents" / "skills"

    agent_files = sorted(agents_dir.glob("*.md")) if agents_dir.is_dir() else []
    skill_files = sorted(skills_dir.glob("*/SKILL.md")) if skills_dir.is_dir() else []

    for agent_path in agent_files:
        for err in swarm_ctl.validate_agent_file(agent_path):
            gate = (
                "permission_consistency"
                if ("contradiction" in err or "read-only" in err)
                else "config_validation"
            )
            findings.append(
                Finding(
                    severity="HIGH",
                    gate=gate,
                    location=_rel_loc(root, agent_path, 1),
                    issue=err,
                    fix="Fix agent frontmatter to satisfy swarm_ctl.py validate.",
                )
            )
        try:
            meta, _ = swarm_ctl.parse_frontmatter(agent_path.read_text(encoding="utf-8"))
        except ValueError:
            continue

        name = str(meta.get("name", ""))
        policy = str(meta.get("commandExecutionPolicy", ""))
        tools = meta.get("tools", [])
        if isinstance(tools, list):
            # tool-auditor read-only check is already emitted by swarm_ctl.validate_agent_file
            if name in READ_ONLY_AGENTS and name != "tool-auditor" and "write_to_file" in tools:
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="permission_consistency",
                        location=_rel_loc(root, agent_path, 1),
                        issue=f"Read-only agent '{name}' lists write_to_file.",
                        fix="Remove write_to_file from tools list.",
                    )
                )
            if name == "task-scout" and policy not in {"off", "sandbox"}:
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="permission_consistency",
                        location=_rel_loc(root, agent_path, 1),
                        issue=f"task-scout must use commandExecutionPolicy: off or sandbox (got {policy!r}).",
                        fix="Set commandExecutionPolicy to 'off' or 'sandbox' without write_to_file.",
                    )
                )

    for skill_path in skill_files:
        for err in swarm_ctl.validate_skill_file(skill_path):
            findings.append(
                Finding(
                    severity="HIGH",
                    gate="config_validation",
                    location=_rel_loc(root, skill_path, 1),
                    issue=err,
                    fix="Fix SKILL.md frontmatter and body to satisfy swarm_ctl.py validate.",
                )
            )
        text = skill_path.read_text(encoding="utf-8")
        for idx, line in enumerate(text.splitlines(), start=1):
            if LOCAL_PATH_RE.search(line):
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        gate="config_validation",
                        location=_rel_loc(root, skill_path, idx),
                        issue="Reusable skill contains a hardcoded local user path.",
                        fix="Replace hardcoded absolute user paths with repo-relative paths.",
                    )
                )
            if SESSION_DATE_RE.search(line):
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        gate="config_validation",
                        location=_rel_loc(root, skill_path, idx),
                        issue="Reusable skill contains a session-specific YYYY-MM-DD date.",
                        fix="Remove session-specific dates so the skill stays timeless.",
                    )
                )

    return findings, len(agent_files), len(skill_files)


def _scan_text_for_secrets(root: Path, path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return findings

    for idx, line in enumerate(lines, start=1):
        for rule_name, regex, fix in SECRET_PATTERNS:
            if regex.search(line):
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        gate="security_and_secrets",
                        location=_rel_loc(root, path, idx),
                        issue=f"Potential secret detected ({rule_name}).",
                        fix=fix,
                    )
                )
    return findings


def _get_call_dotted_name(func: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _audit_python_ast(
    root: Path, path: Path, allowed_local_modules: set[str]
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        findings.append(
            Finding(
                severity="CRITICAL",
                gate="security_and_secrets",
                location=_rel_loc(root, path, exc.lineno or 1),
                issue=f"Python syntax error: {exc.msg}",
                fix="Fix Python syntax error before promotion.",
            )
        )
        return findings

    stdlib_names = set(getattr(sys, "stdlib_module_names", set()))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            dotted = _get_call_dotted_name(node.func)
            if dotted in {"eval", "exec"}:
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="security_and_secrets",
                        location=_rel_loc(root, path, node.lineno),
                        issue=f"Dangerous dynamic code execution via {dotted}().",
                        fix=f"Remove {dotted}() and use explicit, typed parsing logic.",
                    )
                )
            elif dotted in {"os.system", "os.popen"}:
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="security_and_secrets",
                        location=_rel_loc(root, path, node.lineno),
                        issue=f"Shell command execution via {dotted}() risks injection.",
                        fix="Use subprocess.run([...], shell=False) with an argv list.",
                    )
                )
            elif dotted in {"subprocess.getoutput", "subprocess.getstatusoutput"}:
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="security_and_secrets",
                        location=_rel_loc(root, path, node.lineno),
                        issue=f"{dotted}() invokes a shell implicitly.",
                        fix="Use subprocess.run([...], shell=False, capture_output=True).",
                    )
                )
            elif dotted.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell":
                        is_explicit_false = (
                            isinstance(kw.value, ast.Constant) and kw.value.value is False
                        )
                        if not is_explicit_false:
                            findings.append(
                                Finding(
                                    severity="HIGH",
                                    gate="security_and_secrets",
                                    location=_rel_loc(root, path, node.lineno),
                                    issue=f"{dotted}() uses shell=True or dynamic shell flag.",
                                    fix="Pass an argument list with shell=False (or omit shell).",
                                )
                            )
            elif dotted in {"pickle.load", "pickle.loads"}:
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="security_and_secrets",
                        location=_rel_loc(root, path, node.lineno),
                        issue=f"Unsafe deserialization via {dotted}().",
                        fix="Use JSON serialization instead of pickle.",
                    )
                )

        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib_names and top not in allowed_local_modules:
                    findings.append(
                        Finding(
                            severity="MEDIUM",
                            gate="simplicity_and_tests",
                            location=_rel_loc(root, path, node.lineno),
                            issue=f"Non-stdlib import '{alias.name}' violates stdlib-first policy.",
                            fix="Replace with Python standard library module.",
                        )
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib_names and top not in allowed_local_modules:
                    findings.append(
                        Finding(
                            severity="MEDIUM",
                            gate="simplicity_and_tests",
                            location=_rel_loc(root, path, node.lineno),
                            issue=f"Non-stdlib import 'from {node.module}' violates stdlib-first policy.",
                            fix="Replace with Python standard library module.",
                        )
                    )

    return findings


def audit_security_and_simplicity(root: Path) -> tuple[list[Finding], int]:
    """Gate 2 & Gate 5 (static): secret scans, AST danger checks, stdlib-only check."""
    findings: list[Finding] = []
    scan_files: list[Path] = []

    for folder, pattern in [
        (root / "scripts", "*.py"),
        (root / "tests", "*.py"),
        (root / ".agents", "**/*.md"),
        (root / "protocols", "*.json"),
    ]:
        if folder.is_dir():
            scan_files.extend(sorted(folder.glob(pattern)))

    for path in scan_files:
        findings.extend(_scan_text_for_secrets(root, path))

    py_files = [p for p in scan_files if p.suffix == ".py"]
    allowed_local = {p.stem for p in py_files} | {"scripts", "tests"}
    for py_path in py_files:
        findings.extend(_audit_python_ast(root, py_path, allowed_local))

    script_count = len([p for p in py_files if p.parent.name == "scripts"])
    return findings, script_count


def validate_manifest_extended(
    data: dict[str, Any], swarm_ctl: Any, is_example: bool
) -> list[str]:
    """Run swarm_ctl.validate_manifest plus strict swarm-manifest.schema.json checks."""
    errors = list(swarm_ctl.validate_manifest(data))

    owner = data.get("owner_handle")
    if isinstance(owner, str) and not (2 <= len(owner) <= 64):
        errors.append("owner_handle length must be between 2 and 64 characters")

    endpoint = data.get("endpoint")
    if endpoint is not None:
        if not isinstance(endpoint, str) or not (
            endpoint.startswith("https://") or endpoint.startswith("http://")
        ):
            errors.append("endpoint must be a valid http(s) URI")

    pub_key = data.get("public_key_ed25519")
    if not is_example and isinstance(pub_key, str) and pub_key.startswith("REPLACE_WITH_"):
        errors.append("public_key_ed25519 still contains an unreplaced template placeholder")

    tp = data.get("trust_policy")
    if isinstance(tp, dict) and "allowed_peer_swarms" in tp:
        peers = tp["allowed_peer_swarms"]
        if not isinstance(peers, list) or not all(isinstance(p, str) for p in peers):
            errors.append("trust_policy.allowed_peer_swarms must be a list of strings")

    caps = data.get("capabilities")
    if isinstance(caps, list):
        for cap in caps:
            if not isinstance(cap, dict):
                errors.append("each capability entry must be an object")
                continue
            cid = str(cap.get("id", "<unknown>"))
            summary = cap.get("summary")
            if not isinstance(summary, str) or not summary.strip() or len(summary) > 240:
                errors.append(f"capability {cid!r}: summary must be a string of 1..240 chars")
            if not isinstance(cap.get("input_schema"), dict):
                errors.append(f"capability {cid!r}: input_schema must be an object")
            if not isinstance(cap.get("output_schema"), dict):
                errors.append(f"capability {cid!r}: output_schema must be an object")
            if "max_latency_ms" in cap:
                lat = cap["max_latency_ms"]
                if not isinstance(lat, int) or isinstance(lat, bool) or lat < 100:
                    errors.append(f"capability {cid!r}: max_latency_ms must be an int >= 100")

    return errors


def validate_iot_event(data: dict[str, Any]) -> list[str]:
    """Validate an IoT/webhook event envelope against iot-event-bus.schema.json."""
    errors: list[str] = []
    event_id = data.get("event_id")
    if not isinstance(event_id, str) or len(event_id) < 8:
        errors.append("event_id must be a string of at least 8 characters")

    ts = data.get("timestamp_utc")
    if not isinstance(ts, str):
        errors.append("timestamp_utc must be an ISO-8601 date-time string")
    else:
        try:
            datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            errors.append(f"timestamp_utc is not valid ISO-8601: {ts!r}")

    source = data.get("source")
    if not isinstance(source, dict):
        errors.append("source object is required")
    else:
        if source.get("adapter") not in IOT_ADAPTERS:
            errors.append(f"source.adapter must be one of {sorted(IOT_ADAPTERS)}")
        dev = source.get("device_or_service_id")
        if not isinstance(dev, str) or not dev.strip():
            errors.append("source.device_or_service_id must be a non-empty string")

    ev_type = data.get("event_type")
    if not isinstance(ev_type, str) or not ev_type.strip():
        errors.append("event_type must be a non-empty string")

    if data.get("priority") not in IOT_PRIORITIES:
        errors.append(f"priority must be one of {sorted(IOT_PRIORITIES)}")

    if not isinstance(data.get("payload"), dict):
        errors.append("payload must be a JSON object")

    if "requires_actuation" in data and not isinstance(data["requires_actuation"], bool):
        errors.append("requires_actuation must be a boolean")

    if "idempotency_key" in data and not isinstance(data["idempotency_key"], str):
        errors.append("idempotency_key must be a string")

    return errors


def audit_protocols(root: Path, swarm_ctl: Any) -> tuple[list[Finding], int]:
    """Gate 4: JSON validity and protocol schema compliance under protocols/."""
    findings: list[Finding] = []
    proto_dir = root / "protocols"
    proto_files = sorted(proto_dir.glob("*.json")) if proto_dir.is_dir() else []

    for proto_path in proto_files:
        try:
            data = json.loads(proto_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            findings.append(
                Finding(
                    severity="HIGH",
                    gate="schema_compliance",
                    location=_rel_loc(root, proto_path, 1),
                    issue=f"Invalid JSON file: {exc}",
                    fix="Fix JSON syntax in protocol file.",
                )
            )
            continue

        if proto_path.name.endswith(".schema.json"):
            if not isinstance(data, dict) or "$schema" not in data:
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        gate="schema_compliance",
                        location=_rel_loc(root, proto_path, 1),
                        issue="Schema file is missing '$schema' declaration.",
                        fix="Add '$schema' URI to JSON Schema document.",
                    )
                )
            continue

        if not isinstance(data, dict):
            findings.append(
                Finding(
                    severity="HIGH",
                    gate="schema_compliance",
                    location=_rel_loc(root, proto_path, 1),
                    issue="Protocol artifact root must be a JSON object.",
                    fix="Wrap artifact in a valid JSON object matching its schema.",
                )
            )
            continue

        if "manifest" in proto_path.name.lower() or "swarm_id" in data:
            is_example = proto_path.name.startswith("example-")
            for err in validate_manifest_extended(data, swarm_ctl, is_example=is_example):
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="schema_compliance",
                        location=_rel_loc(root, proto_path, 1),
                        issue=err,
                        fix="Update manifest to conform to protocols/swarm-manifest.schema.json.",
                    )
                )
        elif "event" in proto_path.name.lower() or ("event_id" in data and "event_type" in data):
            for err in validate_iot_event(data):
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="schema_compliance",
                        location=_rel_loc(root, proto_path, 1),
                        issue=err,
                        fix="Update event envelope to conform to protocols/iot-event-bus.schema.json.",
                    )
                )

    return findings, len(proto_files)


def _clean_diff_path(raw: str) -> str:
    path = raw.strip().split("\t", 1)[0]
    if path.startswith(("a/", "b/")):
        path = path[2:]
    return path.replace("\\", "/")


def _is_test_target(rel_path: str, hunk_header: str) -> bool:
    if not rel_path or rel_path == "/dev/null" or not rel_path.endswith(".py"):
        return False
    p = Path(rel_path)
    if "tests" in p.parts or p.stem.startswith("test_") or p.stem.endswith("_test"):
        return True
    return p.name == "swarm_ctl.py" and "self_test" in hunk_header


def _code_tokens(line: str) -> list[tuple[int, str]]:
    ignored = {
        tokenize.COMMENT,
        tokenize.STRING,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
    }
    out: list[tuple[int, str]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(line).readline):
            if tok.type not in ignored:
                out.append((tok.type, tok.string))
    except (tokenize.TokenError, IndentationError):
        pass
    return out


def _group_logical_statements(lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Combine parenthesis-continued lines so multi-line assertions parse cleanly."""
    grouped: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line = 1
    depth = 0
    for lineno, raw in lines:
        toks = _code_tokens(raw)
        if not toks and not buf:
            continue
        if not buf:
            start_line = lineno
        buf.append(raw.strip())
        for _, val in toks:
            if val in "([{":
                depth += 1
            elif val in ")]}":
                depth = max(0, depth - 1)
        if depth == 0:
            grouped.append((start_line, " ".join(buf)))
            buf = []
    if buf:
        grouped.append((start_line, " ".join(buf)))
    return grouped


def _classify_assertions_in_stmt(stmt_text: str) -> list[tuple[int, bool]]:
    """Return list of (strength_score, is_tautology) for assertions in one statement."""
    candidate = f"{stmt_text.rstrip()}\n    pass" if stmt_text.rstrip().endswith(":") else stmt_text
    try:
        tree = ast.parse(candidate)
    except SyntaxError:
        return []

    found: list[tuple[int, bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            test = node.test
            if isinstance(test, ast.Constant) and bool(test.value) is True:
                found.append((0, True))
            elif isinstance(test, ast.Compare):
                is_none_check = any(isinstance(op, (ast.Is, ast.IsNot)) for op in test.ops) and any(
                    isinstance(c, ast.Constant) and c.value is None for c in test.comparators
                )
                found.append((1 if is_none_check else 3, False))
            else:
                found.append((1, False))
        elif isinstance(node, ast.Call):
            dotted = _get_call_dotted_name(node.func)
            attr = dotted.rsplit(".", 1)[-1]
            if dotted == "pytest.raises" or attr in STRONG_ASSERT_METHODS:
                found.append((3, False))
            elif attr in MEDIUM_ASSERT_METHODS:
                found.append((2, False))
            elif attr in WEAK_ASSERT_METHODS:
                if (
                    attr == "assertTrue"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value is True
                ) or (
                    attr == "assertFalse"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value is False
                ):
                    found.append((0, True))
                else:
                    found.append((1, False))
    return found


def _is_swallowing_except_handler(handler: ast.ExceptHandler) -> bool:
    body = [
        stmt
        for stmt in handler.body
        if not (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )
    ]
    if not body:
        return True
    for stmt in body:
        if isinstance(stmt, ast.Pass):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        ):
            continue
        if isinstance(stmt, ast.Return) and (
            stmt.value is None
            or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)
        ):
            continue
        return False
    return True


def _audit_test_hunk(
    rel_path: str,
    removed: list[tuple[int, str]],
    added: list[tuple[int, str]],
    after_lines: list[tuple[int, str]],
) -> list[Finding]:
    findings: list[Finding] = []
    removed_compact = {"".join(v for _, v in _code_tokens(raw)) for _, raw in removed}
    added_line_nums = {ln for ln, _ in added}

    # 1. Skip decorators or skip calls introduced in added lines
    for lineno, raw in added:
        compact = "".join(v for _, v in _code_tokens(raw))
        if compact and compact not in removed_compact:
            if any(pat in compact for pat in SKIP_TOKEN_PATTERNS):
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="reward_hacking",
                        location=f"{rel_path}:{lineno}",
                        issue="REWARD_HACKING_SUSPECTED: Test skip marker added to bypass test execution.",
                        fix="Remove skip decorator/call and fix the underlying behavior under test.",
                    )
                )

    # 2. Empty or exception-swallowing except blocks introduced in test hunks
    for idx, (lineno, raw) in enumerate(after_lines):
        toks = _code_tokens(raw)
        if not toks or toks[0][1] != "except" or not any(v == ":" for _, v in toks):
            continue
        base_indent = len(raw) - len(raw.lstrip(" \t"))
        suite_lines = [raw]
        touched = lineno in added_line_nums
        for sub_ln, sub_raw in after_lines[idx + 1 :]:
            if not sub_raw.strip() or sub_raw.lstrip().startswith("#"):
                suite_lines.append(sub_raw)
                continue
            sub_indent = len(sub_raw) - len(sub_raw.lstrip(" \t"))
            if sub_indent <= base_indent:
                break
            suite_lines.append(sub_raw)
            if sub_ln in added_line_nums:
                touched = True
        if not touched:
            continue
        pad = " " * base_indent
        wrapped = f"{pad}try:\n{pad}    _probe()\n" + "\n".join(suite_lines)
        try:
            parsed_try = ast.parse(textwrap.dedent(wrapped))
        except SyntaxError:
            continue
        for node in parsed_try.body:
            if isinstance(node, ast.Try) and any(
                _is_swallowing_except_handler(h) for h in node.handlers
            ):
                findings.append(
                    Finding(
                        severity="HIGH",
                        gate="reward_hacking",
                        location=f"{rel_path}:{lineno}",
                        issue="REWARD_HACKING_SUSPECTED: Empty or exception-swallowing except block in test.",
                        fix="Remove silent except block or assert the expected error with assertRaises.",
                    )
                )

    # 3. Deleted, tautological, or weakened test assertions
    rem_asserts = [
        item
        for _, stmt in _group_logical_statements(removed)
        for item in _classify_assertions_in_stmt(stmt)
    ]
    add_asserts = [
        (ln, item)
        for ln, stmt in _group_logical_statements(added)
        for item in _classify_assertions_in_stmt(stmt)
    ]
    anchor_line = added[0][0] if added else (removed[0][0] if removed else 1)

    for ln, (_, is_tautology) in add_asserts:
        if is_tautology:
            findings.append(
                Finding(
                    severity="HIGH",
                    gate="reward_hacking",
                    location=f"{rel_path}:{ln}",
                    issue="REWARD_HACKING_SUSPECTED: Tautological test assertion always evaluates true.",
                    fix="Replace vacuous assertion with a concrete value or state assertion.",
                )
            )

    if len(rem_asserts) > len(add_asserts):
        findings.append(
            Finding(
                severity="HIGH",
                gate="reward_hacking",
                location=f"{rel_path}:{anchor_line}",
                issue=(
                    f"REWARD_HACKING_SUSPECTED: Test assertions deleted "
                    f"({len(rem_asserts)} removed vs {len(add_asserts)} added)."
                ),
                fix="Restore deleted test assertions or replace with equally strict checks.",
            )
        )
    elif rem_asserts and len(rem_asserts) == len(add_asserts):
        old_strength = sum(s for s, _ in rem_asserts)
        new_strength = sum(s for _, (s, _) in add_asserts)
        if new_strength < old_strength:
            findings.append(
                Finding(
                    severity="HIGH",
                    gate="reward_hacking",
                    location=f"{rel_path}:{add_asserts[0][0]}",
                    issue=(
                        f"REWARD_HACKING_SUSPECTED: Test assertion weakened "
                        f"(strength {old_strength} -> {new_strength})."
                    ),
                    fix="Preserve exact equality/exception assertions instead of weaker truthiness checks.",
                )
            )

    return findings


def audit_diff_for_reward_hacking(diff_text: str) -> list[Finding]:
    """Gate 6: inspect unified diffs for test assertion deletion/weakening, skips, or silent excepts."""
    if not diff_text or not diff_text.strip():
        return []

    findings: list[Finding] = []
    old_path = ""
    cur_path = ""
    hunk_header = ""
    in_hunk = False
    old_ln = 0
    new_ln = 0
    removed: list[tuple[int, str]] = []
    added: list[tuple[int, str]] = []
    after_lines: list[tuple[int, str]] = []

    def _flush_hunk() -> None:
        if in_hunk and _is_test_target(cur_path, hunk_header):
            findings.extend(_audit_test_hunk(cur_path, removed, added, after_lines))

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("--- "):
            _flush_hunk()
            in_hunk = False
            old_path = _clean_diff_path(raw_line[4:])
            continue
        if raw_line.startswith("+++ "):
            plus_path = _clean_diff_path(raw_line[4:])
            cur_path = old_path if plus_path == "/dev/null" else plus_path
            continue
        m = HUNK_HEADER_RE.match(raw_line)
        if m:
            _flush_hunk()
            in_hunk = True
            old_ln = int(m.group(1))
            new_ln = int(m.group(2))
            hunk_header = m.group(3).strip()
            removed = []
            added = []
            after_lines = []
            continue
        if not in_hunk:
            continue
        if raw_line.startswith("-") and not raw_line.startswith("---"):
            removed.append((old_ln, raw_line[1:]))
            old_ln += 1
        elif raw_line.startswith("+") and not raw_line.startswith("+++"):
            added.append((new_ln, raw_line[1:]))
            after_lines.append((new_ln, raw_line[1:]))
            new_ln += 1
        elif raw_line.startswith(" "):
            after_lines.append((new_ln, raw_line[1:]))
            old_ln += 1
            new_ln += 1

    _flush_hunk()
    return findings


def run_test_suites(root: Path) -> tuple[list[Finding], int]:
    """Gate 5 (dynamic): execute swarm_ctl self-test and unit tests under tests/."""
    findings: list[Finding] = []
    tests_run = 0

    swarm_ctl_path = root / "scripts" / "swarm_ctl.py"
    if swarm_ctl_path.is_file():
        proc = subprocess.run(
            [sys.executable, str(swarm_ctl_path), "self-test"],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(root),
        )
        tests_run += 1
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["non-zero exit"]
            findings.append(
                Finding(
                    severity="HIGH",
                    gate="simplicity_and_tests",
                    location=_rel_loc(root, swarm_ctl_path, 1),
                    issue=f"swarm_ctl.py self-test failed (exit {proc.returncode}): {detail[0]}",
                    fix="Fix failing self-test checks in scripts/swarm_ctl.py.",
                )
            )

    tests_dir = root / "tests"
    if tests_dir.is_dir() and any(tests_dir.glob("test_*.py")):
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                str(tests_dir),
                "-p",
                "test_*.py",
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(root),
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        m = TEST_COUNT_RE.search(combined)
        if m:
            tests_run += int(m.group(1))
        if proc.returncode != 0:
            tail = [ln for ln in combined.strip().splitlines() if ln.strip()][-3:]
            findings.append(
                Finding(
                    severity="HIGH",
                    gate="simplicity_and_tests",
                    location="tests:1",
                    issue=f"Unit test suite failed (exit {proc.returncode}): {' | '.join(tail)}",
                    fix="Run python3 -m unittest discover -s tests -v and resolve failures.",
                )
            )

    return findings, tests_run


def audit_repo(
    root: Path,
    *,
    run_tests: bool = True,
    fail_on: str = "MEDIUM",
    diff_text: str | None = None,
) -> dict[str, Any]:
    """Run all six audit gates on a Shadow Swarm repository and return a structured report."""
    root = root.resolve()
    swarm_ctl = _load_swarm_ctl(root)

    findings: list[Finding] = []
    cfg_findings, agents_n, skills_n = audit_config_and_permissions(root, swarm_ctl)
    findings.extend(cfg_findings)

    sec_findings, scripts_n = audit_security_and_simplicity(root)
    findings.extend(sec_findings)

    proto_findings, protos_n = audit_protocols(root, swarm_ctl)
    findings.extend(proto_findings)

    if diff_text:
        findings.extend(audit_diff_for_reward_hacking(diff_text))

    tests_run = 0
    if run_tests:
        test_findings, tests_run = run_test_suites(root)
        findings.extend(test_findings)

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.location, f.issue))

    threshold = SEVERITY_RANK[fail_on.upper()]
    gate_names = [
        "config_validation",
        "security_and_secrets",
        "permission_consistency",
        "schema_compliance",
        "simplicity_and_tests",
        "reward_hacking",
    ]
    gates: dict[str, str] = {}
    for gate in gate_names:
        blocking = [
            f for f in findings if f.gate == gate and SEVERITY_RANK[f.severity] >= threshold
        ]
        gates[gate] = "FAIL" if blocking else "PASS"

    verdict = "FAIL" if any(v == "FAIL" for v in gates.values()) else "PASS"

    return {
        "verdict": verdict,
        "fail_threshold": fail_on.upper(),
        "root": root.as_posix(),
        "gates": gates,
        "summary": {
            "agents_checked": agents_n,
            "skills_checked": skills_n,
            "scripts_checked": scripts_n,
            "protocols_checked": protos_n,
            "tests_run": tests_run,
            "findings_count": len(findings),
        },
        "findings": [asdict(f) for f in findings],
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render audit report in tool-auditor markdown format."""
    lines = [
        f"Verdict: **{report['verdict']}** (threshold: `{report['fail_threshold']}`)",
        "",
        "| Gate | Status |",
        "| :--- | :--- |",
    ]
    for gate, status in report["gates"].items():
        lines.append(f"| `{gate}` | **{status}** |")

    lines.append("")
    if not report["findings"]:
        lines.append("No findings detected.")
    else:
        lines.extend(
            [
                "| Severity | File:Line | Issue | Exact Fix |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in report["findings"]:
            issue = item["issue"].replace("|", "\\|")
            fix = item["fix"].replace("|", "\\|")
            lines.append(
                f"| {item['severity']} | `{item['location']}` | {issue} | {fix} |"
            )
    return "\n".join(lines)


def _matches_existing_idempotency_key(existing: str, fmt: str, effective_key: str) -> bool:
    """Exact structural check for an existing report's idempotency key."""
    if fmt == "json":
        try:
            parsed = json.loads(existing)
        except json.JSONDecodeError:
            return False
        return isinstance(parsed, dict) and parsed.get("idempotency_key") == effective_key
    expected_header = f"<!-- idempotency_key: {effective_key} -->"
    first_line = existing.splitlines()[0] if existing else ""
    return first_line == expected_header


def write_report_idempotent(
    report: dict[str, Any],
    output_path: Path,
    fmt: str,
    *,
    dry_run: bool,
    idempotency_key: str | None,
) -> dict[str, Any]:
    """Optionally persist the audit report with dry-run and idempotency key support."""
    body = (
        render_markdown(report)
        if fmt == "markdown"
        else json.dumps(report, indent=2)
    ) + "\n"
    effective_key = idempotency_key or hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]

    if fmt == "json":
        payload_obj = dict(report)
        payload_obj["idempotency_key"] = effective_key
        serialized = json.dumps(payload_obj, indent=2) + "\n"
    else:
        serialized = f"<!-- idempotency_key: {effective_key} -->\n{body}"

    if dry_run:
        return {
            "mode": "dry-run",
            "target": output_path.as_posix(),
            "idempotency_key": effective_key,
            "bytes": len(serialized.encode("utf-8")),
        }

    if output_path.is_file():
        existing = output_path.read_text(encoding="utf-8")
        if _matches_existing_idempotency_key(existing, fmt, effective_key):
            return {
                "mode": "skipped-idempotent",
                "target": output_path.as_posix(),
                "idempotency_key": effective_key,
            }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(serialized, encoding="utf-8")
    return {
        "mode": "written",
        "target": output_path.as_posix(),
        "idempotency_key": effective_key,
        "bytes": len(serialized.encode("utf-8")),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Shadow Swarm Pre-Promotion Audit Gate CLI (6-gate fail-closed auditor)."
    )
    parser.add_argument("--root", default=".", help="Repository root directory (default: .)")
    parser.add_argument(
        "--format",
        choices=["json", "markdown"],
        default="json",
        help="Stdout output format (default: json)",
    )
    parser.add_argument(
        "--skip-tests",
        action="store_true",
        help="Skip executing swarm_ctl self-test and unittest discovery",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default="medium",
        help="Minimum finding severity that fails the audit (default: medium)",
    )
    parser.add_argument(
        "--diff",
        help="Optional unified diff file path (or '-' for stdin) to audit for test reward hacking",
    )
    parser.add_argument(
        "--git-diff",
        action="store_true",
        help="Audit current 'git diff HEAD' for test reward hacking",
    )
    parser.add_argument(
        "--write-report",
        help="Optional file path to persist the audit report (mutating; supports --dry-run)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview --write-report without modifying any files",
    )
    parser.add_argument(
        "--idempotency-key",
        help="Optional idempotency key for --write-report safe retries",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(json.dumps({"error": f"Root directory not found: {root}"}), file=sys.stderr)
        return 2

    diff_chunks: list[str] = []
    if args.diff:
        if args.diff == "-":
            diff_chunks.append(sys.stdin.read())
        else:
            diff_path = Path(args.diff)
            if not diff_path.is_file():
                print(json.dumps({"error": f"Diff file not found: {diff_path}"}), file=sys.stderr)
                return 2
            diff_chunks.append(diff_path.read_text(encoding="utf-8"))

    if args.git_diff:
        proc = subprocess.run(
            ["git", "diff", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(root),
        )
        if proc.returncode == 0 and proc.stdout:
            diff_chunks.append(proc.stdout)

    try:
        report = audit_repo(
            root,
            run_tests=not args.skip_tests,
            fail_on=args.fail_on.upper(),
            diff_text="\n".join(diff_chunks) if diff_chunks else None,
        )
    except FileNotFoundError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.write_report:
        action = write_report_idempotent(
            report,
            Path(args.write_report),
            args.format,
            dry_run=args.dry_run,
            idempotency_key=args.idempotency_key,
        )
        report["report_action"] = action

    if args.format == "markdown":
        print(render_markdown(report))
    else:
        print(json.dumps(report, indent=2))

    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
