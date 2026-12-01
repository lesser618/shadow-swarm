#!/usr/bin/env python3
"""Shadow Swarm Home Assistant Webhook & MQTT Event Adapter (stdlib-only).

Normalizes incoming Home Assistant (state_changed, call_service, automation
webhooks) and MQTT topic/payload messages to protocols/iot-event-bus.schema.json,
routes read-only telemetry to task-scout (Trust Tier 0), and gates physical
actuation behind Trust Tier 2 human confirmation (with optional rate-limited
allowlists, idempotency tracking, data minimization, and append-only audit logs).

Subcommands:
  ingest             -- Normalize, validate, and route a single JSON payload
                        from a file or stdin.
  serve-webhook      -- Run a local loopback HTTP webhook listener for
                        /webhook/ha and /webhook/mqtt.
  list-pending       -- List pending Trust Tier 2 actuation requests.
  approve            -- Approve a pending Tier 2 actuation request.
  reject             -- Reject a pending Tier 2 actuation request.
  validate-envelope  -- Validate a normalized JSON envelope against
                        protocols/iot-event-bus.schema.json.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

VALID_ADAPTERS = frozenset({"mqtt", "home_assistant", "webhook", "browser", "workspace"})
VALID_PRIORITIES = frozenset({"low", "normal", "high", "critical"})
ALLOWED_ENVELOPE_KEYS = frozenset({
    "event_id",
    "idempotency_key",
    "timestamp_utc",
    "source",
    "event_type",
    "priority",
    "requires_actuation",
    "payload",
})
ALLOWED_SOURCE_KEYS = frozenset({"adapter", "device_or_service_id", "location"})

ACTUATION_DOMAINS = frozenset({
    "lock",
    "climate",
    "switch",
    "light",
    "cover",
    "fan",
    "valve",
    "water_heater",
    "siren",
    "alarm_control_panel",
    "humidifier",
    "vacuum",
    "lawn_mower",
    "media_player",
    "button",
    "script",
    "scene",
    "homeassistant",
})
SECURITY_CRITICAL_DOMAINS = frozenset({
    "lock",
    "alarm_control_panel",
    "siren",
    "valve",
})
READ_ONLY_DOMAINS = frozenset({
    "sensor",
    "binary_sensor",
    "weather",
    "sun",
    "person",
    "zone",
    "device_tracker",
    "calendar",
})
ACTUATION_VERBS = frozenset({
    "unlock",
    "lock",
    "turn_on",
    "turn_off",
    "toggle",
    "open",
    "close",
    "open_cover",
    "close_cover",
    "stop_cover",
    "open_valve",
    "close_valve",
    "set_temperature",
    "set_hvac_mode",
    "set_fan_mode",
    "set_preset_mode",
    "set_humidity",
    "arm_away",
    "arm_home",
    "arm_night",
    "disarm",
    "trigger",
    "press",
    "activate",
    "actuate",
    "set",
    "command",
    "cmd",
    "power_on",
    "power_off",
    "restart",
    "reload",
})
TELEMETRY_LEAVES = frozenset({
    "state",
    "state_changed",
    "status",
    "telemetry",
    "attributes",
    "availability",
    "lwt",
})
MQTT_TELEMETRY_SUFFIXES = frozenset({
    "state",
    "status",
    "telemetry",
    "attributes",
    "availability",
    "LWT",
    "lwt",
})
MQTT_COMMAND_SUFFIXES = frozenset({
    "set",
    "cmd",
    "command",
    "actuate",
    "unlock",
    "lock",
    "turn_on",
    "turn_off",
    "toggle",
    "open",
    "close",
})
CRITICAL_DEVICE_CLASSES = frozenset({
    "smoke",
    "gas",
    "carbon_monoxide",
    "moisture",
    "safety",
    "tamper",
    "problem",
})
HIGH_TELEMETRY_CLASSES = frozenset({
    "motion",
    "occupancy",
    "door",
    "garage_door",
    "window",
    "opening",
    "vibration",
})
SENSITIVE_FIELD_NAMES = frozenset({
    "access_token",
    "auth_token",
    "authorization",
    "api_key",
    "secret",
    "secret_key",
    "webhook_secret",
    "password",
    "ha_token",
    "bearer",
    "cookie",
    "private_key",
    "client_secret",
})

EVENT_TYPE_RE = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)+$")
TOKEN_CLEAN_RE = re.compile(r"[^a-z0-9_]+")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_HTTP_BODY_BYTES = 65_536


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalize_iso_utc(raw_ts: Any) -> str:
    if isinstance(raw_ts, str) and raw_ts.strip():
        candidate = raw_ts.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    return _utc_now_iso()


def _clean_token(val: str, fallback: str = "unknown") -> str:
    cleaned = TOKEN_CLEAN_RE.sub("_", val.strip().lower()).strip("_")
    return cleaned or fallback


def sanitize_payload(obj: Any) -> Any:
    """Recursively redact credentials/tokens for strict federation data minimization."""
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if key_str.lower() in SENSITIVE_FIELD_NAMES:
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = sanitize_payload(v)
        return sanitized
    if isinstance(obj, list):
        return [sanitize_payload(item) for item in obj]
    return obj


def _canonical_hash(data: Any, prefix: str) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()[:16]
    return f"{prefix}-{digest}"


def _extract_domain(entity_or_device: str, explicit_domain: str = "") -> str:
    if explicit_domain:
        return _clean_token(explicit_domain, "")
    if "." in entity_or_device:
        return _clean_token(entity_or_device.split(".", 1)[0], "")
    return ""


def _extract_envelope_domains(
    device_id: str,
    event_type: str,
    payload: dict[str, Any],
) -> set[str]:
    """Collect candidate domains across device_id, event_type, and payload for fail-closed checks."""
    domains: set[str] = set()
    d_dev = _extract_domain(device_id)
    if d_dev:
        domains.add(d_dev)

    ev_parts = [p for p in event_type.lower().split(".") if p]
    if len(ev_parts) >= 3 and ev_parts[0] in {"iot", "ha", "mqtt", "home_assistant"}:
        domains.add(ev_parts[1])
    elif len(ev_parts) >= 2:
        domains.add(ev_parts[0])

    raw_dom = payload.get("domain")
    if isinstance(raw_dom, str) and raw_dom.strip():
        domains.add(_clean_token(raw_dom, ""))

    domains.discard("")
    return domains


def _infer_priority(
    *,
    domains: set[str],
    device_class: str,
    requires_actuation: bool,
    explicit_priority: Any,
) -> str:
    is_sec_crit = bool(domains & SECURITY_CRITICAL_DOMAINS)
    if isinstance(explicit_priority, str) and explicit_priority in VALID_PRIORITIES:
        # Never allow downgrading critical security domains below critical
        if is_sec_crit and requires_actuation:
            return "critical"
        return explicit_priority
    if is_sec_crit or device_class in CRITICAL_DEVICE_CLASSES:
        return "critical"
    if requires_actuation:
        return "high"
    if device_class in HIGH_TELEMETRY_CLASSES:
        return "normal"
    return "low"


def _is_already_normalized(raw: dict[str, Any]) -> bool:
    return (
        isinstance(raw.get("source"), dict)
        and "adapter" in raw["source"]
        and "device_or_service_id" in raw["source"]
        and isinstance(raw.get("event_type"), str)
        and isinstance(raw.get("payload"), dict)
    )


def _normalize_mqtt(
    raw: Any,
    mqtt_topic: str,
    explicit_idempotency_key: str | None,
) -> dict[str, Any]:
    topic = mqtt_topic.strip("/")
    if not topic:
        raise ValueError("MQTT normalization requires a non-empty topic")

    if isinstance(raw, dict) and "topic" in raw and "payload" in raw and mqtt_topic == raw.get("topic"):
        inner_payload = raw["payload"]
        raw_ts = raw.get("timestamp_utc") or raw.get("timestamp")
        raw_loc = raw.get("location")
        raw_prio = raw.get("priority")
        raw_idem = explicit_idempotency_key or raw.get("idempotency_key")
    else:
        inner_payload = raw
        raw_ts = raw.get("timestamp_utc") if isinstance(raw, dict) else None
        raw_loc = raw.get("location") if isinstance(raw, dict) else None
        raw_prio = raw.get("priority") if isinstance(raw, dict) else None
        raw_idem = explicit_idempotency_key

    if not isinstance(inner_payload, dict):
        inner_payload = {"value": inner_payload}
    clean_body = sanitize_payload(inner_payload)

    parts = [p for p in topic.split("/") if p]
    if parts[0].lower() in {"homeassistant", "ha", "mqtt", "iot"} and len(parts) >= 3:
        domain = _clean_token(parts[1], "device")
        action = parts[-1]
        obj_parts = parts[2:-1] or [parts[1]]
        device_id = f"{domain}.{_clean_token('_'.join(obj_parts), 'node')}"
    elif len(parts) >= 3:
        domain = _clean_token(parts[0], "device")
        action = parts[-1]
        device_id = f"{domain}.{_clean_token('_'.join(parts[1:-1]), 'node')}"
    elif len(parts) == 2:
        domain = _clean_token(parts[0], "device")
        action = parts[1]
        device_id = f"{domain}.{_clean_token(parts[0], 'node')}"
    else:
        domain = "mqtt"
        action = "message"
        device_id = _clean_token(parts[0], "mqtt_node")

    action_clean = _clean_token(action, "message")
    has_cmd_key = any(k in clean_body for k in ("service", "command", "cmd", "actuate", "target_state"))
    explicit_act = bool(clean_body.get("requires_actuation", False))

    if explicit_act or action in MQTT_COMMAND_SUFFIXES or action_clean in ACTUATION_VERBS or has_cmd_key:
        requires_actuation = True
    elif action in MQTT_TELEMETRY_SUFFIXES or domain in READ_ONLY_DOMAINS:
        requires_actuation = False
    elif domain in ACTUATION_DOMAINS:
        # Fail-closed when publishing to an actuator topic without an explicit telemetry suffix
        requires_actuation = True
    else:
        requires_actuation = False

    device_class = str(clean_body.get("device_class", "")).lower()
    event_leaf = device_class if (device_class and not requires_actuation) else action_clean
    event_type = f"iot.{domain}.{_clean_token(event_leaf, 'event')}"
    ts_utc = _normalize_iso_utc(raw_ts)

    idem_basis = {
        "adapter": "mqtt",
        "topic": topic,
        "device": device_id,
        "event_type": event_type,
        "timestamp_utc": ts_utc if raw_ts else None,
        "payload": clean_body,
    }
    idem_key = str(raw_idem) if raw_idem else _canonical_hash(idem_basis, "idem")
    event_id = _canonical_hash({"idem": idem_key, "topic": topic}, "evt")

    source: dict[str, Any] = {
        "adapter": "mqtt",
        "device_or_service_id": device_id,
    }
    if isinstance(raw_loc, str) and raw_loc.strip():
        source["location"] = raw_loc.strip()

    payload_out = {"topic": topic, **clean_body}
    domains = _extract_envelope_domains(device_id, event_type, payload_out)
    priority = _infer_priority(
        domains=domains,
        device_class=device_class,
        requires_actuation=requires_actuation,
        explicit_priority=raw_prio,
    )

    return {
        "event_id": event_id,
        "idempotency_key": idem_key,
        "timestamp_utc": ts_utc,
        "source": source,
        "event_type": event_type,
        "priority": priority,
        "requires_actuation": requires_actuation,
        "payload": payload_out,
    }


def _normalize_ha_or_webhook(
    raw: dict[str, Any],
    adapter_hint: str,
    explicit_idempotency_key: str | None,
) -> dict[str, Any]:
    clean_raw = sanitize_payload(raw)
    ha_event_type = str(clean_raw.get("event_type", "")).strip().lower()
    data_block = clean_raw.get("data") if isinstance(clean_raw.get("data"), dict) else {}
    context_block = clean_raw.get("context") if isinstance(clean_raw.get("context"), dict) else {}

    raw_ts = (
        clean_raw.get("time_fired")
        or clean_raw.get("timestamp_utc")
        or clean_raw.get("timestamp")
    )

    # 1. Home Assistant state_changed telemetry event
    if ha_event_type == "state_changed" and isinstance(data_block, dict):
        new_state = data_block.get("new_state") if isinstance(data_block.get("new_state"), dict) else {}
        attrs = new_state.get("attributes") if isinstance(new_state.get("attributes"), dict) else {}
        entity_id = str(
            data_block.get("entity_id") or new_state.get("entity_id") or "home_assistant.unknown"
        )
        domain = _extract_domain(entity_id) or "sensor"
        device_class = _clean_token(str(attrs.get("device_class", "")), "")
        raw_ts = raw_ts or new_state.get("last_updated") or new_state.get("last_changed")
        ts_utc = _normalize_iso_utc(raw_ts)

        location = str(
            attrs.get("area_id") or attrs.get("location") or clean_raw.get("location") or ""
        ).strip()
        leaf = device_class if device_class else "state_changed"
        event_type = f"iot.{domain}.{leaf}"
        requires_actuation = bool(clean_raw.get("requires_actuation", False))

        payload_out = {
            "entity_id": entity_id,
            "state": new_state.get("state"),
            "attributes": attrs,
        }
        if "old_state" in data_block and isinstance(data_block["old_state"], dict):
            payload_out["previous_state"] = data_block["old_state"].get("state")

        context_id = str(context_block.get("id") or "")
        idem_key = (
            explicit_idempotency_key
            or str(clean_raw.get("idempotency_key") or "")
            or _canonical_hash(
                {
                    "context_id": context_id,
                    "entity_id": entity_id,
                    "state": new_state.get("state"),
                    "ts": ts_utc if raw_ts else None,
                },
                "idem",
            )
        )
        clean_ctx = _clean_token(context_id, "")[:16]
        event_id = (
            f"evt-ha-{clean_ctx}"
            if len(clean_ctx) >= 4
            else _canonical_hash({"idem": idem_key, "entity_id": entity_id}, "evt")
        )
        source: dict[str, Any] = {
            "adapter": "home_assistant",
            "device_or_service_id": entity_id,
        }
        if location:
            source["location"] = location

        priority = _infer_priority(
            domains={domain},
            device_class=device_class,
            requires_actuation=requires_actuation,
            explicit_priority=clean_raw.get("priority"),
        )
        return {
            "event_id": event_id,
            "idempotency_key": idem_key,
            "timestamp_utc": ts_utc,
            "source": source,
            "event_type": event_type,
            "priority": priority,
            "requires_actuation": requires_actuation,
            "payload": payload_out,
        }

    # 2. Home Assistant call_service or command/automation webhook
    merged = {**clean_raw, **data_block} if data_block else dict(clean_raw)
    service_data = (
        merged.get("service_data") if isinstance(merged.get("service_data"), dict) else {}
    )
    target_block = merged.get("target") if isinstance(merged.get("target"), dict) else {}

    raw_service = str(merged.get("service") or merged.get("action") or "").strip()
    raw_domain = str(merged.get("domain") or "").strip()
    if "." in raw_service and not raw_domain:
        raw_domain, raw_service = raw_service.split(".", 1)

    raw_entity = (
        merged.get("entity_id")
        or service_data.get("entity_id")
        or target_block.get("entity_id")
        or merged.get("device_id")
        or merged.get("webhook_id")
    )
    if isinstance(raw_entity, list):
        primary_entity = str(raw_entity[0]) if raw_entity else "unknown"
    elif raw_entity is not None:
        primary_entity = str(raw_entity).strip()
    else:
        primary_entity = ""

    domain = _extract_domain(primary_entity, raw_domain)
    service_clean = _clean_token(raw_service, "")

    is_ha_shaped = (
        adapter_hint == "home_assistant"
        or ha_event_type in {"call_service", "automation_triggered", "script_started"}
        or bool(domain and ("." in primary_entity or raw_service))
        or "time_fired" in clean_raw
    )
    adapter = "home_assistant" if is_ha_shaped else (
        adapter_hint if adapter_hint in VALID_ADAPTERS else "webhook"
    )

    if not primary_entity:
        primary_entity = f"{domain}.service" if domain else f"{adapter}.endpoint"

    # Fail-closed physical actuation classification
    explicit_act = clean_raw.get("requires_actuation")
    if explicit_act is True:
        requires_actuation = True
    elif ha_event_type == "call_service":
        requires_actuation = domain not in READ_ONLY_DOMAINS
    elif service_clean in ACTUATION_VERBS or domain in ACTUATION_DOMAINS:
        if service_clean or "state" not in merged or domain in SECURITY_CRITICAL_DOMAINS:
            requires_actuation = True
        else:
            requires_actuation = False
    else:
        requires_actuation = False

    if domain and service_clean:
        event_type = f"iot.{domain}.{service_clean}"
    elif domain:
        leaf = _clean_token(ha_event_type or str(merged.get("state") or "event"), "event")
        event_type = f"iot.{domain}.{leaf}"
    else:
        leaf = _clean_token(service_clean or ha_event_type or "notification", "notification")
        prefix = "iot.webhook" if adapter == "webhook" else "iot.home_assistant"
        event_type = f"{prefix}.{leaf}"

    ts_utc = _normalize_iso_utc(raw_ts)
    location = str(
        merged.get("location") or service_data.get("area_id") or target_block.get("area_id") or ""
    ).strip()

    payload_out: dict[str, Any] = {}
    for k, v in clean_raw.items():
        if k not in {"idempotency_key"}:
            payload_out[k] = v

    device_class = _clean_token(str(merged.get("device_class", "")), "")
    domains = _extract_envelope_domains(primary_entity, event_type, payload_out)
    priority = _infer_priority(
        domains=domains,
        device_class=device_class,
        requires_actuation=requires_actuation,
        explicit_priority=clean_raw.get("priority"),
    )

    context_id = str(context_block.get("id") or clean_raw.get("event_id") or "")
    idem_key = (
        explicit_idempotency_key
        or str(clean_raw.get("idempotency_key") or "")
        or _canonical_hash(
            {
                "adapter": adapter,
                "device": primary_entity,
                "event_type": event_type,
                "context_id": context_id,
                "ts": ts_utc if raw_ts else None,
                "payload": payload_out,
            },
            "idem",
        )
    )
    event_id = (
        context_id
        if (context_id.startswith("evt-") and len(context_id) >= 8)
        else _canonical_hash({"idem": idem_key, "device": primary_entity}, "evt")
    )

    source = {
        "adapter": adapter,
        "device_or_service_id": primary_entity,
    }
    if location:
        source["location"] = location

    return {
        "event_id": event_id,
        "idempotency_key": idem_key,
        "timestamp_utc": ts_utc,
        "source": source,
        "event_type": event_type,
        "priority": priority,
        "requires_actuation": requires_actuation,
        "payload": payload_out,
    }


def normalize_raw_event(
    raw: Any,
    *,
    adapter_hint: str = "auto",
    mqtt_topic: str | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Normalize any supported Home Assistant, MQTT, or webhook payload."""
    if mqtt_topic:
        return _normalize_mqtt(raw, mqtt_topic, idempotency_key)

    if not isinstance(raw, dict):
        raise ValueError("Input event payload must be a JSON object (unless --mqtt-topic is set)")

    if _is_already_normalized(raw):
        clean_payload = sanitize_payload(raw["payload"])
        src_in = raw["source"]
        source: dict[str, Any] = {
            "adapter": src_in["adapter"],
            "device_or_service_id": str(src_in["device_or_service_id"]).strip(),
        }
        if isinstance(src_in.get("location"), str) and src_in["location"].strip():
            source["location"] = src_in["location"].strip()

        ev_type = str(raw["event_type"]).strip().lower()
        domains = _extract_envelope_domains(
            source["device_or_service_id"], ev_type, clean_payload
        )
        ev_parts = ev_type.split(".")
        leaf = ev_parts[-1] if len(ev_parts) >= 2 else ""

        # Fail-closed across device_id, event_type, and payload domains
        requires_actuation = bool(raw.get("requires_actuation", False))
        if leaf in ACTUATION_VERBS and leaf not in TELEMETRY_LEAVES:
            requires_actuation = True
        if (domains & (SECURITY_CRITICAL_DOMAINS | ACTUATION_DOMAINS)) and leaf not in TELEMETRY_LEAVES:
            requires_actuation = True

        ts_utc = _normalize_iso_utc(raw.get("timestamp_utc"))
        idem_key = (
            idempotency_key
            or str(raw.get("idempotency_key") or "")
            or _canonical_hash(
                {
                    "event_id": raw.get("event_id"),
                    "source": source,
                    "event_type": ev_type,
                    "payload": clean_payload,
                },
                "idem",
            )
        )
        raw_eid = str(raw.get("event_id") or "").strip()
        event_id = raw_eid if len(raw_eid) >= 8 else _canonical_hash({"idem": idem_key}, "evt")
        priority = _infer_priority(
            domains=domains,
            device_class="",
            requires_actuation=requires_actuation,
            explicit_priority=raw.get("priority"),
        )
        return {
            "event_id": event_id,
            "idempotency_key": idem_key,
            "timestamp_utc": ts_utc,
            "source": source,
            "event_type": ev_type,
            "priority": priority,
            "requires_actuation": requires_actuation,
            "payload": clean_payload,
        }

    if adapter_hint == "mqtt" or ("topic" in raw and "payload" in raw):
        topic = str(raw.get("topic") or "").strip()
        return _normalize_mqtt(raw, topic, idempotency_key)

    return _normalize_ha_or_webhook(raw, adapter_hint, idempotency_key)


def validate_envelope(envelope: Any) -> list[str]:
    """Validate a normalized event envelope against protocols/iot-event-bus.schema.json."""
    if not isinstance(envelope, dict):
        return ["Envelope root must be a JSON object"]

    errors: list[str] = []
    extra_top = sorted(set(envelope.keys()) - ALLOWED_ENVELOPE_KEYS)
    if extra_top:
        errors.append(f"Unexpected top-level properties: {extra_top}")

    event_id = envelope.get("event_id")
    if not isinstance(event_id, str) or len(event_id) < 8:
        errors.append("event_id must be a string with minLength 8")

    if "idempotency_key" in envelope:
        idem = envelope["idempotency_key"]
        if not isinstance(idem, str) or not idem.strip():
            errors.append("idempotency_key must be a non-empty string")

    ts = envelope.get("timestamp_utc")
    if not isinstance(ts, str):
        errors.append("timestamp_utc must be an ISO-8601 date-time string")
    else:
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                errors.append("timestamp_utc must include timezone offset or 'Z'")
        except ValueError:
            errors.append(f"timestamp_utc is not valid ISO-8601: {ts!r}")

    source = envelope.get("source")
    if not isinstance(source, dict):
        errors.append("source must be an object")
    else:
        extra_src = sorted(set(source.keys()) - ALLOWED_SOURCE_KEYS)
        if extra_src:
            errors.append(f"Unexpected source properties: {extra_src}")
        if source.get("adapter") not in VALID_ADAPTERS:
            errors.append(f"source.adapter must be one of {sorted(VALID_ADAPTERS)}")
        dev = source.get("device_or_service_id")
        if not isinstance(dev, str) or not dev.strip():
            errors.append("source.device_or_service_id must be a non-empty string")
        if "location" in source and not isinstance(source["location"], str):
            errors.append("source.location must be a string")

    ev_type = envelope.get("event_type")
    if not isinstance(ev_type, str) or not EVENT_TYPE_RE.match(ev_type):
        errors.append(
            f"event_type must be dot-delimited lowercase identifier (got {ev_type!r})"
        )

    if envelope.get("priority") not in VALID_PRIORITIES:
        errors.append(f"priority must be one of {sorted(VALID_PRIORITIES)}")

    if "requires_actuation" in envelope and not isinstance(envelope["requires_actuation"], bool):
        errors.append("requires_actuation must be a boolean")

    if not isinstance(envelope.get("payload"), dict):
        errors.append("payload must be a JSON object")

    return errors


def verify_hmac_signature(
    raw_bytes: bytes,
    signature_header: str | None,
    *,
    secret_env: str = "SWARM_WEBHOOK_SECRET",
) -> tuple[bool, str]:
    """Verify HMAC-SHA256 webhook signature using constant-time comparison."""
    secret = os.environ.get(secret_env, "")
    if not secret:
        return False, f"Environment variable {secret_env} is not set or empty"
    if not signature_header or not signature_header.strip():
        return False, "Missing webhook HMAC signature"

    provided = signature_header.strip()
    if provided.lower().startswith("sha256="):
        provided = provided.split("=", 1)[1].strip()

    expected = hmac.new(secret.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, provided.lower()):
        return False, "Invalid webhook HMAC signature"
    return True, "ok"


def _read_json_store(path: Path, default: Any) -> Any:
    """Read a JSON state file; fail closed on corruption instead of resetting state."""
    if not path.exists():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Corrupted or unreadable state store {path.as_posix()}: {exc}") from exc
    if not isinstance(data, type(default)):
        raise ValueError(f"Invalid root type in state store {path.as_posix()}")
    return data


def _write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(path)


def _append_audit_log(state_dir: Path, entry: dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    audit_file = state_dir / "audit.jsonl"
    with audit_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, separators=(",", ":")) + "\n")


def _evaluate_allowlist(
    envelope: dict[str, Any],
    allowlist_rules: list[dict[str, Any]],
    rate_store: dict[str, list[float]],
    now_epoch: float,
) -> tuple[str, dict[str, Any] | None]:
    """Evaluate explicit rate-limited allowlist rules for non-security-critical actuation.

    Returns ("NONE" | "ALLOWED" | "RATE_LIMITED", matched_rule).
    """
    device_id = envelope["source"]["device_or_service_id"]
    event_type = envelope["event_type"]
    domains = _extract_envelope_domains(device_id, event_type, envelope.get("payload", {}))
    is_sec_crit = bool(domains & SECURITY_CRITICAL_DOMAINS)

    for rule in allowlist_rules:
        if not isinstance(rule, dict):
            continue
        if rule.get("device_or_service_id") != device_id:
            continue
        if rule.get("event_type") != event_type:
            continue
        # Fail-closed for physical locks, alarms, sirens, valves unless explicitly opted in
        if is_sec_crit and rule.get("allow_security_critical") is not True:
            continue

        max_per_hour = rule.get("max_per_hour")
        if not isinstance(max_per_hour, int) or isinstance(max_per_hour, bool) or max_per_hour < 1:
            continue

        rule_key = f"{device_id}|{event_type}"
        recent = [ts for ts in rate_store.get(rule_key, []) if now_epoch - ts < 3600.0]
        if len(recent) >= max_per_hour:
            rate_store[rule_key] = recent
            return "RATE_LIMITED", rule

        recent.append(now_epoch)
        rate_store[rule_key] = recent
        return "ALLOWED", rule

    return "NONE", None


def route_and_gate_envelope(
    envelope: dict[str, Any],
    *,
    state_dir: Path,
    caller_identity: str = "local-adapter",
    allowlist_rules: list[dict[str, Any]] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Enforce idempotency, route telemetry to task-scout, and gate actuation at Tier 2."""
    val_errors = validate_envelope(envelope)
    if val_errors:
        raise ValueError(f"Normalized envelope failed schema validation: {val_errors}")

    idem_key = envelope["idempotency_key"]
    event_id = envelope["event_id"]
    device_id = envelope["source"]["device_or_service_id"]
    event_type = envelope["event_type"]
    requires_actuation = bool(envelope.get("requires_actuation", False))

    processed_path = state_dir / "processed_keys.json"
    pending_path = state_dir / "pending_approvals.json"
    rate_path = state_dir / "rate_window.json"

    processed: dict[str, Any] = _read_json_store(processed_path, {})
    pending: dict[str, Any] = _read_json_store(pending_path, {})
    rate_store: dict[str, list[float]] = _read_json_store(rate_path, {})

    now_iso = _utc_now_iso()
    now_epoch = datetime.now(timezone.utc).timestamp()

    # 1. Idempotency check
    if idem_key in processed:
        prev = processed[idem_key]
        corr_id = prev.get("correlation_id", _canonical_hash({"idem": idem_key}, "corr"))
        scope = (
            f"actuation:{device_id}:{event_type}"
            if requires_actuation
            else f"telemetry:{device_id}:{event_type}"
        )
        audit_entry = {
            "timestamp_utc": now_iso,
            "correlation_id": corr_id,
            "event_id": event_id,
            "idempotency_key": idem_key,
            "caller_identity": caller_identity,
            "scope": scope,
            "trust_tier": prev.get("trust_tier", 2 if requires_actuation else 0),
            "outcome": "DUPLICATE_IGNORED",
            "original_outcome": prev.get("decision"),
            "dry_run": dry_run,
        }
        if not dry_run:
            _append_audit_log(state_dir, audit_entry)
        return {
            "verdict": "PASS",
            "dry_run": dry_run,
            "envelope": envelope,
            "routing": {
                "decision": "DUPLICATE_IGNORED",
                "original_decision": prev.get("decision"),
                "trust_tier": prev.get("trust_tier", 2 if requires_actuation else 0),
                "route_target": "none",
                "actuation_permitted": False,
                "approval_id": prev.get("approval_id"),
                "correlation_id": corr_id,
            },
            "audit_entry": audit_entry,
        }

    corr_id = _canonical_hash({"event_id": event_id, "idem": idem_key}, "corr")

    # 2. Tier 0 Read-Only Telemetry -> task-scout
    if not requires_actuation:
        decision = "ROUTED_TELEMETRY"
        trust_tier = 0
        route_target = "task-scout"
        actuation_permitted = False
        approval_id = None
        scope = f"telemetry:{device_id}:{event_type}"

    # 3. Physical Actuation -> Tier 2 Human Approval Gate (or explicit rate-limited allowlist)
    else:
        scope = f"actuation:{device_id}:{event_type}"
        allow_status, matched_rule = _evaluate_allowlist(
            envelope, allowlist_rules or [], rate_store, now_epoch
        )
        if allow_status == "ALLOWED" and matched_rule is not None:
            decision = "ALLOWLISTED_RATE_LIMITED"
            trust_tier = 1
            route_target = "iot-actuator-allowlisted"
            actuation_permitted = True
            approval_id = None
        else:
            decision = (
                "RATE_LIMIT_EXCEEDED_TIER2"
                if allow_status == "RATE_LIMITED"
                else "PENDING_TIER2_APPROVAL"
            )
            trust_tier = 2
            route_target = "shadow-orchestrator"
            actuation_permitted = False
            approval_id = _canonical_hash({"corr": corr_id, "device": device_id}, "appr")
            pending[approval_id] = {
                "approval_id": approval_id,
                "correlation_id": corr_id,
                "caller_identity": caller_identity,
                "scope": scope,
                "trust_tier": 2,
                "status": "PENDING",
                "reason": (
                    "Allowlist hourly rate limit exceeded; escalated to Tier 2 human confirmation."
                    if allow_status == "RATE_LIMITED"
                    else "Physical IoT actuation requires explicit Tier 2 human confirmation."
                ),
                "requested_at_utc": now_iso,
                "envelope": envelope,
            }

    processed[idem_key] = {
        "event_id": event_id,
        "decision": decision,
        "trust_tier": trust_tier,
        "approval_id": approval_id,
        "correlation_id": corr_id,
        "recorded_at_utc": now_iso,
    }

    audit_entry = {
        "timestamp_utc": now_iso,
        "correlation_id": corr_id,
        "event_id": event_id,
        "idempotency_key": idem_key,
        "caller_identity": caller_identity,
        "scope": scope,
        "trust_tier": trust_tier,
        "outcome": decision,
        "approval_id": approval_id,
        "dry_run": dry_run,
    }

    if not dry_run:
        _write_json_atomic(processed_path, processed)
        if approval_id is not None:
            _write_json_atomic(pending_path, pending)
        if allowlist_rules:
            _write_json_atomic(rate_path, rate_store)
        _append_audit_log(state_dir, audit_entry)

    routing: dict[str, Any] = {
        "decision": decision,
        "trust_tier": trust_tier,
        "route_target": route_target,
        "actuation_permitted": actuation_permitted,
        "correlation_id": corr_id,
    }
    if approval_id is not None:
        routing["approval_id"] = approval_id
        routing["human_prompt"] = (
            f"Tier 2 approval required for {scope}. "
            f"Run: python3 scripts/ha_iot_adapter.py approve --approval-id {approval_id} --approver <handle>"
        )

    return {
        "verdict": "PASS",
        "dry_run": dry_run,
        "envelope": envelope,
        "routing": routing,
        "audit_entry": audit_entry,
    }


def resolve_tier2_approval(
    *,
    state_dir: Path,
    approval_id: str,
    approve: bool,
    approver: str,
    reason: str = "",
    dry_run: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Approve or reject a queued Tier 2 physical actuation request (idempotent)."""
    pending_path = state_dir / "pending_approvals.json"
    pending: dict[str, Any] = _read_json_store(pending_path, {})

    if approval_id not in pending:
        return 1, {"verdict": "FAIL", "error": f"Unknown approval_id: {approval_id}"}

    record = dict(pending[approval_id])
    target_status = "APPROVED" if approve else "REJECTED"
    now_iso = _utc_now_iso()

    if record.get("status") == target_status:
        return 0, {
            "verdict": "PASS",
            "dry_run": dry_run,
            "mode": "skipped-idempotent",
            "approval": record,
        }
    if record.get("status") in {"APPROVED", "REJECTED"} and record.get("status") != target_status:
        return 1, {
            "verdict": "FAIL",
            "error": (
                f"Approval {approval_id} already finalized as {record.get('status')} "
                f"by {record.get('resolved_by')}"
            ),
        }

    record["status"] = target_status
    record["resolved_by"] = approver
    record["resolved_at_utc"] = now_iso
    if reason:
        record["resolution_note"] = reason

    outcome = "APPROVED_TIER2" if approve else "REJECTED_TIER2"
    audit_entry = {
        "timestamp_utc": now_iso,
        "correlation_id": record["correlation_id"],
        "event_id": record["envelope"]["event_id"],
        "idempotency_key": record["envelope"]["idempotency_key"],
        "caller_identity": approver,
        "scope": record["scope"],
        "trust_tier": 2,
        "outcome": outcome,
        "approval_id": approval_id,
        "dry_run": dry_run,
    }

    if not dry_run:
        pending[approval_id] = record
        _write_json_atomic(pending_path, pending)
        _append_audit_log(state_dir, audit_entry)

    return 0, {
        "verdict": "PASS",
        "dry_run": dry_run,
        "mode": "resolved",
        "actuation_permitted": approve,
        "approval": record,
        "audit_entry": audit_entry,
    }


def create_webhook_server(
    host: str,
    port: int,
    *,
    state_dir: Path,
    allowlist_rules: list[dict[str, Any]],
    require_hmac: bool,
    secret_env: str,
    dry_run: bool,
) -> HTTPServer:
    """Create a bounded, local HTTP webhook listener for Home Assistant and MQTT bridges."""

    class WebhookHandler(BaseHTTPRequestHandler):
        server_version = "ShadowSwarmIoTAdapter/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = (json.dumps(body) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok", "dry_run": dry_run})
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/webhook/ha":
                adapter_hint = "home_assistant"
            elif self.path == "/webhook/mqtt":
                adapter_hint = "mqtt"
            elif self.path == "/webhook/generic":
                adapter_hint = "webhook"
            else:
                self._send_json(404, {"error": f"Unsupported webhook path: {self.path}"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length header"})
                return

            if content_length <= 0 or content_length > MAX_HTTP_BODY_BYTES:
                self._send_json(
                    413 if content_length > MAX_HTTP_BODY_BYTES else 400,
                    {"error": f"Request body must be 1..{MAX_HTTP_BODY_BYTES} bytes"},
                )
                return

            raw_bytes = self.rfile.read(content_length)
            caller = self.headers.get("X-Swarm-Caller", f"http:{self.client_address[0]}")

            if require_hmac:
                sig = self.headers.get("X-Swarm-Signature-256")
                ok, msg = verify_hmac_signature(raw_bytes, sig, secret_env=secret_env)
                if not ok:
                    if not dry_run:
                        _append_audit_log(
                            state_dir,
                            {
                                "timestamp_utc": _utc_now_iso(),
                                "correlation_id": _canonical_hash(
                                    {"path": self.path, "len": content_length}, "corr"
                                ),
                                "caller_identity": caller,
                                "scope": f"webhook:{self.path}",
                                "trust_tier": 2,
                                "outcome": "AUTH_FAILED",
                                "reason": msg,
                            },
                        )
                    self._send_json(401, {"verdict": "FAIL", "error": msg})
                    return

            try:
                payload_obj = json.loads(raw_bytes.decode("utf-8"))
                idem_hdr = self.headers.get("X-Idempotency-Key")
                mqtt_topic_hdr = self.headers.get("X-MQTT-Topic")
                envelope = normalize_raw_event(
                    payload_obj,
                    adapter_hint=adapter_hint,
                    mqtt_topic=mqtt_topic_hdr,
                    idempotency_key=idem_hdr,
                )
                result = route_and_gate_envelope(
                    envelope,
                    state_dir=state_dir,
                    caller_identity=caller,
                    allowlist_rules=allowlist_rules,
                    dry_run=dry_run,
                )
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                self._send_json(400, {"verdict": "FAIL", "error": str(exc)})
                return

            decision = result["routing"]["decision"]
            http_status = 202 if decision in {"PENDING_TIER2_APPROVAL", "RATE_LIMIT_EXCEEDED_TIER2"} else 200
            self._send_json(http_status, result)

    return HTTPServer((host, port), WebhookHandler)


def _load_allowlist(path_str: str | None) -> list[dict[str, Any]]:
    if not path_str:
        return []
    raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("rules"), list):
        return raw["rules"]
    if isinstance(raw, list):
        return raw
    raise ValueError("Allowlist JSON must be a list of rule objects or {'rules': [...]}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Shadow Swarm Home Assistant Webhook & MQTT Adapter with Tier 2 Gating"
    )
    parser.add_argument(
        "--state-dir",
        default=".swarm-state/iot",
        help="Directory for idempotency keys, pending Tier 2 queue, and audit.jsonl",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ing = sub.add_parser("ingest", help="Normalize, validate, and gate a single event payload")
    p_ing.add_argument("--input", default="-", help="Path to raw JSON file or '-' for stdin")
    p_ing.add_argument(
        "--adapter",
        choices=["auto", "home_assistant", "mqtt", "webhook"],
        default="auto",
        help="Source adapter hint (default: auto)",
    )
    p_ing.add_argument("--mqtt-topic", help="MQTT topic when ingesting raw MQTT payload")
    p_ing.add_argument("--idempotency-key", help="Explicit idempotency key for safe retries")
    p_ing.add_argument("--caller", default="cli-local", help="Caller identity for audit log")
    p_ing.add_argument("--allowlist", help="Optional JSON file of rate-limited allowlist rules")
    p_ing.add_argument("--require-hmac", action="store_true", help="Require HMAC-SHA256 signature")
    p_ing.add_argument("--hmac-signature", help="Hex HMAC-SHA256 signature of raw input bytes")
    p_ing.add_argument(
        "--secret-env",
        default="SWARM_WEBHOOK_SECRET",
        help="Env var holding webhook HMAC secret (default: SWARM_WEBHOOK_SECRET)",
    )
    p_ing.add_argument("--dry-run", action="store_true", help="Preview without mutating state files")

    p_srv = sub.add_parser("serve-webhook", help="Run local HTTP listener for HA/MQTT webhooks")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    p_srv.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Permit non-loopback bind (requires --require-hmac)",
    )
    p_srv.add_argument("--require-hmac", action="store_true", help="Require X-Swarm-Signature-256")
    p_srv.add_argument(
        "--secret-env",
        default="SWARM_WEBHOOK_SECRET",
        help="Env var holding webhook HMAC secret",
    )
    p_srv.add_argument("--allowlist", help="Optional JSON file of rate-limited allowlist rules")
    p_srv.add_argument(
        "--max-requests",
        type=int,
        default=0,
        help="Exit cleanly after handling N HTTP requests (0 = run until interrupted)",
    )
    p_srv.add_argument("--dry-run", action="store_true", help="Do not persist state or audit files")

    p_ls = sub.add_parser("list-pending", help="List Tier 2 actuation requests awaiting approval")
    p_ls.add_argument(
        "--status",
        choices=["PENDING", "APPROVED", "REJECTED", "ALL"],
        default="PENDING",
    )

    p_app = sub.add_parser("approve", help="Approve a pending Tier 2 actuation request")
    p_app.add_argument("--approval-id", required=True)
    p_app.add_argument("--approver", required=True, help="Human operator handle")
    p_app.add_argument("--reason", default="", help="Optional approval note")
    p_app.add_argument("--dry-run", action="store_true")

    p_rej = sub.add_parser("reject", help="Reject a pending Tier 2 actuation request")
    p_rej.add_argument("--approval-id", required=True)
    p_rej.add_argument("--approver", required=True, help="Human operator handle")
    p_rej.add_argument("--reason", default="", help="Optional rejection reason")
    p_rej.add_argument("--dry-run", action="store_true")

    p_val = sub.add_parser(
        "validate-envelope",
        help="Validate a JSON file against protocols/iot-event-bus.schema.json",
    )
    p_val.add_argument("path", help="Path to normalized IoT event envelope JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    state_dir = Path(args.state_dir)

    if args.cmd == "validate-envelope":
        try:
            data = json.loads(Path(args.path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(json.dumps({"verdict": "FAIL", "errors": [str(exc)]}, indent=2))
            return 1
        errs = validate_envelope(data)
        print(json.dumps({"verdict": "PASS" if not errs else "FAIL", "errors": errs}, indent=2))
        return 0 if not errs else 1

    if args.cmd == "list-pending":
        try:
            pending: dict[str, Any] = _read_json_store(state_dir / "pending_approvals.json", {})
        except ValueError as exc:
            print(json.dumps({"verdict": "FAIL", "error": str(exc)}, indent=2))
            return 1
        items = [
            rec
            for rec in pending.values()
            if args.status == "ALL" or rec.get("status") == args.status
        ]
        print(json.dumps({"count": len(items), "items": items}, indent=2))
        return 0

    if args.cmd in {"approve", "reject"}:
        try:
            rc, res = resolve_tier2_approval(
                state_dir=state_dir,
                approval_id=args.approval_id,
                approve=(args.cmd == "approve"),
                approver=args.approver,
                reason=args.reason,
                dry_run=args.dry_run,
            )
        except ValueError as exc:
            print(json.dumps({"verdict": "FAIL", "error": str(exc)}, indent=2))
            return 1
        print(json.dumps(res, indent=2))
        return rc

    if args.cmd == "ingest":
        try:
            if args.input == "-":
                raw_bytes = sys.stdin.read().encode("utf-8")
            else:
                raw_bytes = Path(args.input).read_bytes()
        except OSError as exc:
            print(json.dumps({"verdict": "FAIL", "error": str(exc)}), file=sys.stderr)
            return 2

        if args.require_hmac:
            ok, msg = verify_hmac_signature(
                raw_bytes, args.hmac_signature, secret_env=args.secret_env
            )
            if not ok:
                if not args.dry_run:
                    _append_audit_log(
                        state_dir,
                        {
                            "timestamp_utc": _utc_now_iso(),
                            "correlation_id": _canonical_hash({"len": len(raw_bytes)}, "corr"),
                            "caller_identity": args.caller,
                            "scope": "cli:ingest",
                            "trust_tier": 2,
                            "outcome": "AUTH_FAILED",
                            "reason": msg,
                        },
                    )
                print(json.dumps({"verdict": "FAIL", "error": msg}, indent=2))
                return 1

        try:
            raw_obj = json.loads(raw_bytes.decode("utf-8"))
            rules = _load_allowlist(args.allowlist)
            envelope = normalize_raw_event(
                raw_obj,
                adapter_hint=args.adapter,
                mqtt_topic=args.mqtt_topic,
                idempotency_key=args.idempotency_key,
            )
            result = route_and_gate_envelope(
                envelope,
                state_dir=state_dir,
                caller_identity=args.caller,
                allowlist_rules=rules,
                dry_run=args.dry_run,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, OSError) as exc:
            print(json.dumps({"verdict": "FAIL", "error": str(exc)}, indent=2))
            return 1

        print(json.dumps(result, indent=2))
        return 0

    if args.cmd == "serve-webhook":
        if args.host not in LOOPBACK_HOSTS:
            if not (args.allow_non_loopback and args.require_hmac):
                print(
                    json.dumps({
                        "verdict": "FAIL",
                        "error": (
                            "Refusing non-loopback bind without both "
                            "--allow-non-loopback and --require-hmac"
                        ),
                    }),
                    file=sys.stderr,
                )
                return 2
        try:
            rules = _load_allowlist(args.allowlist)
            server = create_webhook_server(
                args.host,
                args.port,
                state_dir=state_dir,
                allowlist_rules=rules,
                require_hmac=args.require_hmac,
                secret_env=args.secret_env,
                dry_run=args.dry_run,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(json.dumps({"verdict": "FAIL", "error": str(exc)}), file=sys.stderr)
            return 2

        bound_host, bound_port = server.server_address[:2]
        print(
            json.dumps({
                "status": "listening",
                "host": bound_host,
                "port": bound_port,
                "require_hmac": args.require_hmac,
                "dry_run": args.dry_run,
            }),
            flush=True,
        )
        handled = 0
        try:
            while args.max_requests == 0 or handled < args.max_requests:
                server.handle_request()
                handled += 1
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
