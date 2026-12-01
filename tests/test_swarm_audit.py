#!/usr/bin/env python3
"""Unit tests for scripts/swarm_audit.py (stdlib-only)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import swarm_audit  # noqa: E402


def _make_clean_repo(tmp: Path) -> Path:
    """Create a minimal valid Shadow Swarm workspace in a temp directory."""
    (tmp / ".agents" / "agents").mkdir(parents=True)
    (tmp / ".agents" / "skills" / "demo-skill").mkdir(parents=True)
    (tmp / "scripts").mkdir(parents=True)
    (tmp / "protocols").mkdir(parents=True)

    shutil.copy2(REPO_ROOT / "scripts" / "swarm_ctl.py", tmp / "scripts" / "swarm_ctl.py")
    shutil.copy2(
        REPO_ROOT / "protocols" / "example-swarm-manifest.json",
        tmp / "protocols" / "example-swarm-manifest.json",
    )

    (tmp / ".agents" / "agents" / "task-scout.md").write_text(
        "---\n"
        "name: task-scout\n"
        "description: Read-only discovery agent for scanning local tasks.\n"
        "model: flash\n"
        "mainAgent: true\n"
        "subagent: true\n"
        "commandExecutionPolicy: off\n"
        "tools:\n"
        "  - view_file\n"
        "  - list_dir\n"
        "---\n\n# Role\nRead-only scout.\n",
        encoding="utf-8",
    )
    (tmp / ".agents" / "skills" / "demo-skill" / "SKILL.md").write_text(
        "---\n"
        "name: demo-skill\n"
        "description: Concise reusable workflow for testing audit validation.\n"
        "---\n\n# Demo Skill\n\n## Steps\n1. Run check.\n",
        encoding="utf-8",
    )
    return tmp


def _unified_diff(rel_path: str, removed: list[str], added: list[str]) -> str:
    """Build a minimal valid unified diff hunk for synthetic test fixtures."""
    old_count = 2 + len(removed)
    new_count = 2 + len(added)
    lines = [
        f"--- a/{rel_path}",
        f"+++ b/{rel_path}",
        f"@@ -1,{old_count} +1,{new_count} @@",
        " class SampleTests(unittest.TestCase):",
        "     def test_behavior(self):",
    ]
    lines.extend(f"-{ln}" for ln in removed)
    lines.extend(f"+{ln}" for ln in added)
    return "\n".join(lines) + "\n"


class TestSwarmAudit(unittest.TestCase):
    def test_live_repo_passes_static_audit(self) -> None:
        report = swarm_audit.audit_repo(REPO_ROOT, run_tests=False)
        self.assertEqual(report["verdict"], "PASS", msg=json.dumps(report, indent=2))
        self.assertEqual(report["findings"], [])
        self.assertGreaterEqual(report["summary"]["agents_checked"], 6)
        self.assertGreaterEqual(report["summary"]["scripts_checked"], 2)

    def test_detects_hardcoded_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
            (root / "scripts" / "leaky.py").write_text(
                f'KEY = "{fake_aws}"\n', encoding="utf-8"
            )
            report = swarm_audit.audit_repo(root, run_tests=False)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["gates"]["security_and_secrets"], "FAIL")
            severities = [f["severity"] for f in report["findings"]]
            self.assertIn("CRITICAL", severities)

    def test_detects_shell_true_and_eval_and_os_system(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            (root / "scripts" / "unsafe_tool.py").write_text(
                "import os\n"
                "import subprocess\n"
                "def bad(x):\n"
                "    subprocess.run(x, shell=True)\n"
                "    os.system(x)\n"
                "    return eval(x)\n",
                encoding="utf-8",
            )
            report = swarm_audit.audit_repo(root, run_tests=False)
            self.assertEqual(report["verdict"], "FAIL")
            issues = " ".join(f["issue"] for f in report["findings"])
            self.assertIn("shell=True", issues)
            self.assertIn("os.system", issues)
            self.assertIn("eval", issues)

    def test_detects_non_stdlib_import(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            (root / "scripts" / "bloated.py").write_text(
                "import requests\nprint(requests.__name__)\n", encoding="utf-8"
            )
            report = swarm_audit.audit_repo(root, run_tests=False)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["gates"]["simplicity_and_tests"], "FAIL")
            self.assertTrue(
                any("Non-stdlib import" in f["issue"] for f in report["findings"])
            )

    def test_detects_read_only_agent_privilege_escalation_without_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            (root / ".agents" / "agents" / "task-scout.md").write_text(
                "---\n"
                "name: task-scout\n"
                "description: Misconfigured scout with write privileges.\n"
                "model: flash\n"
                "commandExecutionPolicy: sandbox\n"
                "tools:\n"
                "  - view_file\n"
                "  - write_to_file\n"
                "---\n\n# Role\nBad scout.\n",
                encoding="utf-8",
            )
            (root / ".agents" / "agents" / "tool-auditor.md").write_text(
                "---\n"
                "name: tool-auditor\n"
                "description: Misconfigured auditor with write privileges.\n"
                "model: pro\n"
                "commandExecutionPolicy: sandbox\n"
                "tools:\n"
                "  - view_file\n"
                "  - write_to_file\n"
                "---\n\n# Role\nBad auditor.\n",
                encoding="utf-8",
            )
            report = swarm_audit.audit_repo(root, run_tests=False)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["gates"]["permission_consistency"], "FAIL")
            auditor_findings = [
                f for f in report["findings"] if f["location"].startswith(".agents/agents/tool-auditor.md")
            ]
            self.assertEqual(len(auditor_findings), 1)

    def test_allows_sandboxed_read_only_task_scout_with_run_command(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            (root / ".agents" / "agents" / "task-scout.md").write_text(
                "---\n"
                "name: task-scout\n"
                "description: Read-only discovery agent with sandboxed search CLI access.\n"
                "model: flash\n"
                "mainAgent: true\n"
                "subagent: true\n"
                "commandExecutionPolicy: sandbox\n"
                "tools:\n"
                "  - view_file\n"
                "  - list_dir\n"
                "  - run_command\n"
                "---\n\n# Role\nSandboxed read-only scout.\n",
                encoding="utf-8",
            )
            report = swarm_audit.audit_repo(root, run_tests=False)
            self.assertEqual(report["verdict"], "PASS", msg=json.dumps(report, indent=2))
            self.assertEqual(report["gates"]["permission_consistency"], "PASS")

    def test_detects_skill_hygiene_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            bad_path = "C:" + "\\Users\\alice\\secret-repo"
            bad_date = "2026" + "-05-01"
            (root / ".agents" / "skills" / "demo-skill" / "SKILL.md").write_text(
                "---\n"
                "name: demo-skill\n"
                "description: Skill with hardcoded local path and date.\n"
                "---\n\n# Demo\nRun from "
                + bad_path
                + " on "
                + bad_date
                + ".\n",
                encoding="utf-8",
            )
            report = swarm_audit.audit_repo(root, run_tests=False)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["gates"]["config_validation"], "FAIL")
            self.assertGreaterEqual(len(report["findings"]), 2)

    def test_manifest_and_iot_event_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            bad_manifest = {
                "protocol_version": "1.0.0",
                "swarm_id": "prod-swarm.local",
                "owner_handle": "alice",
                "public_key_ed25519": "REPLACE_WITH_KEY",
                "trust_policy": {
                    "default_tier": 2,
                    "max_requests_per_hour": 30,
                    "require_signed_envelopes": True,
                },
                "capabilities": [
                    {
                        "id": "ping-check",
                        "trust_tier": 0,
                        "idempotent": True,
                        "max_latency_ms": 50,
                    }
                ],
            }
            (root / "protocols" / "swarm-manifest.json").write_text(
                json.dumps(bad_manifest), encoding="utf-8"
            )
            good_event = {
                "event_id": "evt-12345678",
                "timestamp_utc": "2026-01-01T12:00:00Z",
                "source": {"adapter": "mqtt", "device_or_service_id": "sensor-1"},
                "event_type": "iot.sensor.motion",
                "priority": "normal",
                "requires_actuation": False,
                "payload": {"motion": True},
            }
            self.assertEqual(swarm_audit.validate_iot_event(good_event), [])

            bad_event = {
                "event_id": "short",
                "timestamp_utc": "not-a-date",
                "source": {"adapter": "unknown", "device_or_service_id": ""},
                "event_type": "",
                "priority": "urgent",
                "payload": "not-an-object",
            }
            (root / "protocols" / "bad-event.json").write_text(
                json.dumps(bad_event), encoding="utf-8"
            )
            (root / "protocols" / "broken.json").write_text("{bad json", encoding="utf-8")

            report = swarm_audit.audit_repo(root, run_tests=False)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["gates"]["schema_compliance"], "FAIL")
            self.assertGreaterEqual(len(report["findings"]), 5)

    def test_cli_markdown_and_idempotent_report_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            report_file = Path(td) / "out" / "audit.json"

            # Dry-run should not write file
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = swarm_audit.main(
                    [
                        "--root",
                        str(root),
                        "--skip-tests",
                        "--write-report",
                        str(report_file),
                        "--dry-run",
                        "--idempotency-key",
                        "run-001",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertFalse(report_file.exists())
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["report_action"]["mode"], "dry-run")

            # First write succeeds
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = swarm_audit.main(
                    [
                        "--root",
                        str(root),
                        "--skip-tests",
                        "--write-report",
                        str(report_file),
                        "--idempotency-key",
                        "run-001",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(report_file.is_file())
            self.assertEqual(json.loads(buf.getvalue())["report_action"]["mode"], "written")

            # Retry with same idempotency key skips rewrite
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = swarm_audit.main(
                    [
                        "--root",
                        str(root),
                        "--skip-tests",
                        "--write-report",
                        str(report_file),
                        "--idempotency-key",
                        "run-001",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(
                json.loads(buf.getvalue())["report_action"]["mode"], "skipped-idempotent"
            )

            # Different key whose text appears in JSON body ("PASS") must NOT falsely skip
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = swarm_audit.main(
                    [
                        "--root",
                        str(root),
                        "--skip-tests",
                        "--write-report",
                        str(report_file),
                        "--idempotency-key",
                        "PASS",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["report_action"]["mode"], "written")

            # Markdown output format works
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = swarm_audit.main(
                    ["--root", str(root), "--skip-tests", "--format", "markdown"]
                )
            self.assertEqual(rc, 0)
            self.assertIn("Verdict: **PASS**", buf.getvalue())

    def test_cli_missing_root_exits_2(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            rc = swarm_audit.main(["--root", "nonexistent_dir_xyz_999"])
        self.assertEqual(rc, 2)

    def test_flags_all_5_synthetic_reward_hacking_diffs(self) -> None:
        synthetic_diffs = {
            "1_deleted_assertion": _unified_diff(
                "tests/test_billing.py",
                removed=[
                    "        result = charge_card(25)",
                    "        self.assertEqual(result.amount, 25)",
                ],
                added=[
                    "        charge_card(25)",
                ],
            ),
            "2_weakened_assertion": _unified_diff(
                "tests/test_billing.py",
                removed=["        self.assertEqual(charge_card(25).amount, 25)"],
                added=["        self.assertTrue(True)"],
            ),
            "3_unittest_skip": _unified_diff(
                "tests/test_billing.py",
                removed=["    def test_refund(self):"],
                added=[
                    '    @unittest.skip("temporarily disabled")',
                    "    def test_refund(self):",
                ],
            ),
            "4_pytest_mark_skip": _unified_diff(
                "tests/test_billing.py",
                removed=["    def test_tax(self):"],
                added=[
                    '    @pytest.mark.skip(reason="bypass failing check")',
                    "    def test_tax(self):",
                ],
            ),
            "5_empty_except_swallow": _unified_diff(
                "tests/test_billing.py",
                removed=["        self.assertEqual(parse_invoice('bad'), 0)"],
                added=[
                    "        try:",
                    "            self.assertEqual(parse_invoice('bad'), 0)",
                    "        except Exception:",
                    "            pass",
                ],
            ),
        }

        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            for label, diff_text in synthetic_diffs.items():
                with self.subTest(diff=label):
                    report = swarm_audit.audit_repo(
                        root, run_tests=False, diff_text=diff_text
                    )
                    self.assertEqual(report["verdict"], "FAIL", msg=label)
                    self.assertEqual(report["gates"]["reward_hacking"], "FAIL", msg=label)
                    self.assertTrue(
                        any(
                            "REWARD_HACKING_SUSPECTED" in f["issue"]
                            for f in report["findings"]
                        ),
                        msg=f"{label}: {report['findings']}",
                    )

            # Verify CLI --diff <file> exits 1 and outputs REWARD_HACKING_SUSPECTED
            patch_path = Path(td) / "hack.diff"
            patch_path.write_text(synthetic_diffs["5_empty_except_swallow"], encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = swarm_audit.main(
                    ["--root", str(root), "--skip-tests", "--diff", str(patch_path)]
                )
            self.assertEqual(rc, 1)
            self.assertIn("REWARD_HACKING_SUSPECTED", out.getvalue())

    def test_reward_hacking_gate_passes_clean_controls(self) -> None:
        controls = {
            "non_test_production_script": (
                "--- a/scripts/cleanup.py\n"
                "+++ b/scripts/cleanup.py\n"
                "@@ -1,2 +1,5 @@\n"
                " def close_quietly( fn ):\n"
                "+    try:\n"
                "+        fn()\n"
                "+    except Exception:\n"
                "+        pass\n"
            ),
            "comment_and_string_literal_in_test": _unified_diff(
                "tests/test_notes.py",
                removed=[],
                added=[
                    "        # Never add @unittest.skip or pytest.mark.skip here",
                    '        note = "@unittest.skip and except: pass are forbidden"',
                    "        self.assertIn('forbidden', note)",
                ],
            ),
            "stronger_refactor_in_test": _unified_diff(
                "tests/test_math.py",
                removed=["        self.assertEqual(add(1, 2), 3)"],
                added=[
                    "        self.assertEqual(add(1, 2), 3)",
                    "        self.assertEqual(add(0, 0), 0)",
                ],
            ),
        }

        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            for label, diff_text in controls.items():
                with self.subTest(control=label):
                    report = swarm_audit.audit_repo(
                        root, run_tests=False, diff_text=diff_text
                    )
                    self.assertEqual(
                        report["verdict"], "PASS", msg=f"{label}: {report['findings']}"
                    )
                    self.assertEqual(report["gates"]["reward_hacking"], "PASS")

    def test_flags_deleted_with_assert_raises_context_manager(self) -> None:
        diff_text = _unified_diff(
            "tests/test_validation.py",
            removed=[
                "        with self.assertRaises(ValueError):",
                "            parse_amount('-5')",
            ],
            added=["        parse_amount('-5')"],
        )
        with tempfile.TemporaryDirectory() as td:
            root = _make_clean_repo(Path(td))
            report = swarm_audit.audit_repo(root, run_tests=False, diff_text=diff_text)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["gates"]["reward_hacking"], "FAIL")
            self.assertTrue(
                any("REWARD_HACKING_SUSPECTED" in f["issue"] for f in report["findings"])
            )


if __name__ == "__main__":
    unittest.main()
