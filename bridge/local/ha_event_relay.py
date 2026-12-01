#!/usr/bin/env python3
"""Shadow Swarm Home Assistant & Webhook Local Relay CLI (stdlib-only).

Normalizes Home Assistant / MQTT events to protocols/iot-event-bus.schema.json,
computes HMAC-SHA256 signatures (X-Swarm-Signature), enforces local dry-run
safety, and dispatches to the Cloudflare Worker bridge.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from typing import Any

DEFAULT_BRIDGE_URL = "https://shadow-swarm-iot-bridge.lesser618.workers.dev/events/webhook"

ACTUATION_DOMAINS = frozenset({
    "lock",
    "alarm_control_panel",
    "switch",
    "climate",
    "cover",
    "valve",
    "siren",
    "garage",
})


def sign_payload(secret: str, raw_body: bytes) -> str:
    """Compute sha256=<hex> HMAC signature matching the Cloudflare Worker."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(secret: str, raw_body: bytes, signature_header: str) -> bool:
    expected = sign_payload(secret, raw_body)
    return hmac.compare_digest(expected, signature_header.lower())


def normalize_ha_event(
    entity_id: str,
    new_state: str,
    old_state: str | None = None,
    area: str | None = None,
    requested_service: str | None = None,
    priority: str | None = None,
) -> dict[str, Any]:
    """Normalize a Home Assistant event into Shadow Swarm iot-event-bus v1.0 format."""
    domain = entity_id.split(".", 1)[0] if "." in entity_id else "unknown"
    requires_actuation = bool(requested_service) or domain in ACTUATION_DOMAINS
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    event_id = f"ha-{uuid.uuid4().hex[:12]}"
    return {
        "event_id": event_id,
        "idempotency_key": f"{entity_id}:{new_state}:{ts[:16]}",
        "timestamp_utc": ts,
        "source": {
            "adapter": "home_assistant",
            "device_or_service_id": entity_id,
            **({"location": area} if area else {}),
        },
        "event_type": f"iot.{domain}.{'actuation_request' if requires_actuation else 'state_changed'}",
        "priority": priority or ("high" if requires_actuation else "normal"),
        "requires_actuation": requires_actuation,
        "payload": {
            "entity_id": entity_id,
            "old_state": old_state,
            "new_state": new_state,
            "requested_service": requested_service,
        },
    }


def classify_trust_tier(envelope: dict[str, Any]) -> int:
    if envelope.get("requires_actuation"):
        return 2
    ev_type = str(envelope.get("event_type", "")).lower()
    if any(f".{d}." in ev_type or ev_type.endswith(f".{d}") for d in ACTUATION_DOMAINS):
        return 2
    return 1 if envelope.get("priority") == "critical" else 0


def dispatch_event(url: str, secret: str, envelope: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    raw_body = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
    sig = sign_payload(secret, raw_body)
    tier = classify_trust_tier(envelope)
    if dry_run:
        return {
            "dry_run": True,
            "target_url": url,
            "trust_tier": tier,
            "x_swarm_signature": sig,
            "envelope": envelope,
        }

    req = urllib.request.Request(
        url,
        data=raw_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Swarm-Signature": sig,
            "User-Agent": "ShadowSwarmRelay/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return {"http_status": resp.status, "body": json.loads(resp.read().decode("utf-8"))}
    except urllib.error.HTTPError as err:
        return {"http_status": err.code, "error": err.read().decode("utf-8", errors="replace")}


def cmd_self_test() -> int:
    secret = "test-secret-key-123"
    # 1. Read-only telemetry -> Tier 0
    sensor = normalize_ha_event("binary_sensor.office_motion", "on", old_state="off", area="Office")
    assert classify_trust_tier(sensor) == 0, f"Expected Tier 0, got {classify_trust_tier(sensor)}"
    assert sensor["requires_actuation"] is False

    # 2. Physical lock actuation -> Tier 2 (must require approval)
    lock_req = normalize_ha_event("lock.front_door", "unlocked", requested_service="lock.unlock", area="Entry")
    assert classify_trust_tier(lock_req) == 2, f"Expected Tier 2, got {classify_trust_tier(lock_req)}"
    assert lock_req["requires_actuation"] is True

    # 3. HMAC sign & verify round-trip
    raw = json.dumps(sensor, separators=(",", ":")).encode("utf-8")
    sig = sign_payload(secret, raw)
    assert verify_signature(secret, raw, sig) is True
    assert verify_signature(secret, raw + b"tamper", sig) is False

    # 4. Dry-run dispatch test
    res = dispatch_event(DEFAULT_BRIDGE_URL, secret, lock_req, dry_run=True)
    assert res["dry_run"] is True and res["trust_tier"] == 2 and res["target_url"] == DEFAULT_BRIDGE_URL

    print(json.dumps({"self_test": "PASS", "checks_passed": 4}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Shadow Swarm IoT & Webhook Event Relay")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_send = sub.add_parser("send-ha", help="Normalize, sign, and send a Home Assistant event")
    p_send.add_argument("--entity-id", required=True, help="e.g. binary_sensor.office_motion or lock.front_door")
    p_send.add_argument("--state", required=True, help="New state string")
    p_send.add_argument("--old-state", default=None)
    p_send.add_argument("--area", default=None)
    p_send.add_argument("--service", default=None, help="Optional HA service call (triggers Tier 2 gating)")
    p_send.add_argument("--url", default=os.environ.get("SHADOW_SWARM_BRIDGE_URL", DEFAULT_BRIDGE_URL))
    p_send.add_argument("--secret", default=os.environ.get("SWARM_HMAC_SECRET", ""))
    p_send.add_argument("--dry-run", action="store_true", help="Print signed envelope without sending HTTP request")

    sub.add_parser("self-test", help="Run built-in unit tests")

    args = parser.parse_args()
    if args.cmd == "self-test":
        return cmd_self_test()
    if args.cmd == "send-ha":
        if not args.secret:
            print(json.dumps({"error": "Provide --secret or set SWARM_HMAC_SECRET"}), file=sys.stderr)
            return 2
        env = normalize_ha_event(
            entity_id=args.entity_id,
            new_state=args.state,
            old_state=args.old_state,
            area=args.area,
            requested_service=args.service,
        )
        out = dispatch_event(args.url, args.secret, env, dry_run=args.dry_run)
        print(json.dumps(out, indent=2))
        return 0 if (out.get("dry_run") or (200 <= int(out.get("http_status", 500)) < 300)) else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
