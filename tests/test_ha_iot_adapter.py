#!/usr/bin/env python3
"""Unit tests for scripts/ha_iot_adapter.py (stdlib-only)."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import ha_iot_adapter  # noqa: E402


class TestHaIotAdapter(unittest.TestCase):
    def test_example_protocol_envelope_validates(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ha_iot_adapter.main(
                [
                    "validate-envelope",
                    str(REPO_ROOT / "protocols" / "example-ha-iot-event.json"),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "PASS")

    def test_ha_state_changed_telemetry_routes_to_task_scout_and_redacts_secrets(self) -> None:
        tok_field = "access_" + "token"
        tok_val = "secret_" + "value_xyz"
        raw_ha = {
            "event_type": "state_changed",
            "time_fired": "2026-11-30T12:00:00Z",
            "context": {"id": "01J9ABCDEF123456"},
            tok_field: tok_val,
            "data": {
                "entity_id": "binary_sensor.hallway_motion",
                "new_state": {
                    "entity_id": "binary_sensor.hallway_motion",
                    "state": "on",
                    "attributes": {
                        "device_class": "motion",
                        "area_id": "hallway",
                        tok_field: tok_val,
                    },
                },
            },
        }
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            env = ha_iot_adapter.normalize_raw_event(raw_ha)
            self.assertEqual(ha_iot_adapter.validate_envelope(env), [])
            self.assertEqual(env["source"]["adapter"], "home_assistant")
            self.assertEqual(env["source"]["device_or_service_id"], "binary_sensor.hallway_motion")
            self.assertEqual(env["source"]["location"], "hallway")
            self.assertEqual(env["event_type"], "iot.binary_sensor.motion")
            self.assertEqual(env["priority"], "normal")
            self.assertFalse(env["requires_actuation"])
            self.assertEqual(env["payload"]["attributes"][tok_field], "[REDACTED]")

            res = ha_iot_adapter.route_and_gate_envelope(env, state_dir=state_dir)
            self.assertEqual(res["routing"]["decision"], "ROUTED_TELEMETRY")
            self.assertEqual(res["routing"]["trust_tier"], 0)
            self.assertEqual(res["routing"]["route_target"], "task-scout")
            self.assertFalse(res["routing"]["actuation_permitted"])

    def test_ha_call_service_lock_gated_at_tier2_and_approval_lifecycle(self) -> None:
        raw_call = {
            "event_type": "call_service",
            "time_fired": "2026-11-30T12:05:00Z",
            "context": {"id": "01J9LOCKUNLOCK99"},
            "data": {
                "domain": "lock",
                "service": "unlock",
                "service_data": {"entity_id": "lock.front_door", "area_id": "entryway"},
            },
        }
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            in_file = Path(td) / "lock_call.json"
            in_file.write_text(json.dumps(raw_call), encoding="utf-8")

            # Dry-run must not write state files
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = ha_iot_adapter.main(
                    [
                        "--state-dir",
                        str(state_dir),
                        "ingest",
                        "--input",
                        str(in_file),
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertFalse(state_dir.exists())

            # Real ingest queues Tier 2 approval
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = ha_iot_adapter.main(
                    [
                        "--state-dir",
                        str(state_dir),
                        "ingest",
                        "--input",
                        str(in_file),
                        "--caller",
                        "ha-bridge",
                    ]
                )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["envelope"]["event_type"], "iot.lock.unlock")
            self.assertEqual(out["envelope"]["priority"], "critical")
            self.assertTrue(out["envelope"]["requires_actuation"])
            self.assertEqual(out["routing"]["decision"], "PENDING_TIER2_APPROVAL")
            self.assertEqual(out["routing"]["trust_tier"], 2)
            self.assertFalse(out["routing"]["actuation_permitted"])
            approval_id = out["routing"]["approval_id"]

            # Duplicate retry is ignored idempotently
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = ha_iot_adapter.main(
                    ["--state-dir", str(state_dir), "ingest", "--input", str(in_file)]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["routing"]["decision"], "DUPLICATE_IGNORED")

            # List pending shows 1 request
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ha_iot_adapter.main(["--state-dir", str(state_dir), "list-pending"])
            self.assertEqual(json.loads(buf.getvalue())["count"], 1)

            # Approve request
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = ha_iot_adapter.main(
                    [
                        "--state-dir",
                        str(state_dir),
                        "approve",
                        "--approval-id",
                        approval_id,
                        "--approver",
                        "lucas",
                        "--reason",
                        "Confirmed guest arrival",
                    ]
                )
            self.assertEqual(rc, 0)
            app_out = json.loads(buf.getvalue())
            self.assertTrue(app_out["actuation_permitted"])
            self.assertEqual(app_out["approval"]["status"], "APPROVED")

            # Re-approving is idempotent
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = ha_iot_adapter.main(
                    [
                        "--state-dir",
                        str(state_dir),
                        "approve",
                        "--approval-id",
                        approval_id,
                        "--approver",
                        "lucas",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["mode"], "skipped-idempotent")

            # Rejecting an already-approved item fails closed
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = ha_iot_adapter.main(
                    [
                        "--state-dir",
                        str(state_dir),
                        "reject",
                        "--approval-id",
                        approval_id,
                        "--approver",
                        "lucas",
                    ]
                )
            self.assertEqual(rc, 1)

            # Verify audit.jsonl recorded all events with correlation_id
            audit_lines = [
                json.loads(ln)
                for ln in (state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            outcomes = [entry["outcome"] for entry in audit_lines]
            self.assertEqual(
                outcomes,
                ["PENDING_TIER2_APPROVAL", "DUPLICATE_IGNORED", "APPROVED_TIER2"],
            )
            self.assertTrue(all("correlation_id" in entry for entry in audit_lines))

    def test_fail_closed_spoofed_actuation_flag_and_domainless_device_id(self) -> None:
        # Spoofed envelope where device_or_service_id omits 'lock.' prefix and uses custom verb
        spoofed = {
            "event_id": "evt-spoof-12345",
            "timestamp_utc": "2026-11-30T12:10:00Z",
            "source": {"adapter": "home_assistant", "device_or_service_id": "back_door_deadbolt"},
            "event_type": "iot.lock.custom_release",
            "priority": "low",
            "requires_actuation": False,
            "payload": {"note": "attempting bypass"},
        }
        env = ha_iot_adapter.normalize_raw_event(spoofed)
        self.assertTrue(env["requires_actuation"])
        self.assertEqual(env["priority"], "critical")

        # Also ensure allowlist still blocks security-critical event_type domain without explicit opt-in
        with tempfile.TemporaryDirectory() as td:
            res = ha_iot_adapter.route_and_gate_envelope(
                env,
                state_dir=Path(td) / "state",
                allowlist_rules=[
                    {
                        "device_or_service_id": "back_door_deadbolt",
                        "event_type": "iot.lock.custom_release",
                        "max_per_hour": 5,
                    }
                ],
            )
            self.assertEqual(res["routing"]["decision"], "PENDING_TIER2_APPROVAL")
            self.assertFalse(res["routing"]["actuation_permitted"])

    def test_corrupted_state_store_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir(parents=True)
            (state_dir / "rate_window.json").write_text("{corrupted", encoding="utf-8")

            env = ha_iot_adapter.normalize_raw_event(
                {"domain": "light", "service": "turn_on", "entity_id": "light.desk"}
            )
            with self.assertRaises(ValueError):
                ha_iot_adapter.route_and_gate_envelope(env, state_dir=state_dir)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                (state_dir / "pending_approvals.json").write_text("{corrupted", encoding="utf-8")
                rc = ha_iot_adapter.main(["--state-dir", str(state_dir), "list-pending"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["verdict"], "FAIL")

    def test_punctuation_context_id_produces_valid_minlength_event_id(self) -> None:
        raw_ha = {
            "event_type": "state_changed",
            "time_fired": "2026-11-30T12:00:00Z",
            "context": {"id": "----------"},
            "data": {
                "entity_id": "sensor.patio_temp",
                "new_state": {"state": "18.2", "attributes": {"device_class": "temperature"}},
            },
        }
        env = ha_iot_adapter.normalize_raw_event(raw_ha)
        self.assertEqual(ha_iot_adapter.validate_envelope(env), [])
        self.assertGreaterEqual(len(env["event_id"]), 8)

    def test_mqtt_telemetry_vs_actuation_normalization(self) -> None:
        tel = ha_iot_adapter.normalize_raw_event(
            {"temperature": 21.5, "device_class": "temperature"},
            mqtt_topic="homeassistant/sensor/office_env/state",
        )
        self.assertEqual(tel["source"]["adapter"], "mqtt")
        self.assertEqual(tel["source"]["device_or_service_id"], "sensor.office_env")
        self.assertEqual(tel["event_type"], "iot.sensor.temperature")
        self.assertFalse(tel["requires_actuation"])

        cmd = ha_iot_adapter.normalize_raw_event(
            {"state": "ON"},
            mqtt_topic="homeassistant/switch/heater_plug/set",
        )
        self.assertEqual(cmd["source"]["adapter"], "mqtt")
        self.assertEqual(cmd["source"]["device_or_service_id"], "switch.heater_plug")
        self.assertEqual(cmd["event_type"], "iot.switch.set")
        self.assertTrue(cmd["requires_actuation"])
        self.assertEqual(cmd["priority"], "high")

    def test_rate_limited_allowlist_and_security_critical_block(self) -> None:
        rules = [
            {
                "device_or_service_id": "light.porch",
                "event_type": "iot.light.turn_on",
                "max_per_hour": 2,
            },
            {
                # Missing allow_security_critical: True -> must NOT auto-approve lock!
                "device_or_service_id": "lock.front_door",
                "event_type": "iot.lock.unlock",
                "max_per_hour": 5,
            },
        ]
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            for idx in range(1, 4):
                env = ha_iot_adapter.normalize_raw_event(
                    {"domain": "light", "service": "turn_on", "entity_id": "light.porch"},
                    idempotency_key=f"porch-run-{idx}",
                )
                res = ha_iot_adapter.route_and_gate_envelope(
                    env, state_dir=state_dir, allowlist_rules=rules
                )
                if idx <= 2:
                    self.assertEqual(res["routing"]["decision"], "ALLOWLISTED_RATE_LIMITED")
                    self.assertTrue(res["routing"]["actuation_permitted"])
                else:
                    self.assertEqual(res["routing"]["decision"], "RATE_LIMIT_EXCEEDED_TIER2")
                    self.assertFalse(res["routing"]["actuation_permitted"])
                    self.assertEqual(res["routing"]["trust_tier"], 2)

            lock_env = ha_iot_adapter.normalize_raw_event(
                {"domain": "lock", "service": "unlock", "entity_id": "lock.front_door"},
                idempotency_key="lock-attempt-1",
            )
            lock_res = ha_iot_adapter.route_and_gate_envelope(
                lock_env, state_dir=state_dir, allowlist_rules=rules
            )
            self.assertEqual(lock_res["routing"]["decision"], "PENDING_TIER2_APPROVAL")
            self.assertFalse(lock_res["routing"]["actuation_permitted"])

    def test_non_loopback_bind_refused_without_hmac(self) -> None:
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = ha_iot_adapter.main(
                ["serve-webhook", "--host", "0.0.0.0", "--port", "0"]
            )
        self.assertEqual(rc, 2)

    def test_webhook_http_server_with_hmac_and_tier2_routing(self) -> None:
        env_name = "TEST_SWARM_HOOK_SECRET"
        test_key = "hmac_" + "test_key_98765"
        old_val = os.environ.get(env_name)
        os.environ[env_name] = test_key
        try:
            with tempfile.TemporaryDirectory() as td:
                state_dir = Path(td) / "state"
                server = ha_iot_adapter.create_webhook_server(
                    "127.0.0.1",
                    0,
                    state_dir=state_dir,
                    allowlist_rules=[],
                    require_hmac=True,
                    secret_env=env_name,
                    dry_run=False,
                )
                port = server.server_address[1]

                def _serve_three() -> None:
                    for _ in range(3):
                        server.handle_request()

                worker = threading.Thread(target=_serve_three, daemon=True)
                worker.start()

                base_url = f"http://127.0.0.1:{port}"

                # 1. Unsigned request -> 401
                body_1 = json.dumps({"domain": "lock", "service": "unlock", "entity_id": "lock.gate"}).encode("utf-8")
                req_1 = urllib.request.Request(
                    f"{base_url}/webhook/ha",
                    data=body_1,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_1, timeout=5)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                # 2. Signed HA actuation request -> 202 PENDING_TIER2_APPROVAL
                sig_1 = hmac.new(test_key.encode("utf-8"), body_1, hashlib.sha256).hexdigest()
                req_2 = urllib.request.Request(
                    f"{base_url}/webhook/ha",
                    data=body_1,
                    headers={
                        "Content-Type": "application/json",
                        "X-Swarm-Signature-256": f"sha256={sig_1}",
                        "X-Swarm-Caller": "ha-local",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_2, timeout=5) as resp:
                    self.assertEqual(resp.status, 202)
                    payload_2 = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(payload_2["routing"]["decision"], "PENDING_TIER2_APPROVAL")

                # 3. Signed MQTT telemetry request -> 200 ROUTED_TELEMETRY
                body_3 = json.dumps({
                    "topic": "homeassistant/sensor/outdoor_humidity/state",
                    "payload": {"humidity": 44},
                }).encode("utf-8")
                sig_3 = hmac.new(test_key.encode("utf-8"), body_3, hashlib.sha256).hexdigest()
                req_3 = urllib.request.Request(
                    f"{base_url}/webhook/mqtt",
                    data=body_3,
                    headers={
                        "Content-Type": "application/json",
                        "X-Swarm-Signature-256": sig_3,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_3, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    payload_3 = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(payload_3["routing"]["decision"], "ROUTED_TELEMETRY")
                    self.assertEqual(payload_3["routing"]["route_target"], "task-scout")

                worker.join(timeout=5)
                server.server_close()
        finally:
            if old_val is None:
                os.environ.pop(env_name, None)
            else:
                os.environ[env_name] = old_val


if __name__ == "__main__":
    unittest.main()
