/**
 * Shadow Swarm Real-Time Webhook & IoT Event Bridge (Cloudflare Worker)
 *
 * Endpoints:
 *   GET  /health                     - Health probe
 *   POST /events/webhook             - Generic signed Shadow Swarm event ingestion
 *   POST /events/home-assistant      - Home Assistant state/trigger normalization + ingestion
 *   POST /approvals/:id/decision     - Human Tier-2 approval/rejection for physical actuation
 *
 * Security:
 *   - HMAC-SHA256 verification (X-Swarm-Signature: sha256=<hex>) using constant-time comparison
 *   - Strict Trust Tier classification: physical IoT actuation is ALWAYS gated as Tier 2
 *     (pending_approval) and never auto-executed on ingest.
 *   - Idempotent persistence to Supabase via UNIQUE(idempotency_key) + on_conflict=idempotency_key.
 */

export interface Env {
  SWARM_HMAC_SECRET: string;
  APPROVAL_API_TOKEN: string;
  SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY: string;
  HA_BASE_URL?: string;
  HA_LONG_LIVED_TOKEN?: string;
}

interface SwarmEventEnvelope {
  event_id: string;
  idempotency_key: string;
  timestamp_utc: string;
  source: {
    adapter: "mqtt" | "home_assistant" | "webhook" | "browser" | "workspace";
    device_or_service_id: string;
    location?: string;
  };
  event_type: string;
  priority: "low" | "normal" | "high" | "critical";
  requires_actuation: boolean;
  payload: Record<string, unknown>;
}

const ACTUATION_DOMAINS = new Set([
  "lock",
  "alarm_control_panel",
  "switch",
  "climate",
  "cover",
  "valve",
  "siren",
  "garage",
]);

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function verifyHmacSha256(
  secret: string,
  rawBody: string,
  signatureHeader: string | null
): Promise<boolean> {
  if (!secret || !signatureHeader) return false;
  const prefix = "sha256=";
  const provided = signatureHeader.startsWith(prefix)
    ? signatureHeader.slice(prefix.length).toLowerCase()
    : signatureHeader.toLowerCase();

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(rawBody));
  const expected = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return timingSafeEqualHex(expected, provided);
}

function classifyTrustTier(evt: SwarmEventEnvelope): 0 | 1 | 2 {
  if (evt.requires_actuation) return 2;
  const lowerType = evt.event_type.toLowerCase();
  for (const domain of ACTUATION_DOMAINS) {
    if (lowerType.includes(`.${domain}.`) || lowerType.endsWith(`.${domain}`)) {
      return 2;
    }
  }
  if (evt.priority === "critical") return 1;
  return 0;
}

function validateEnvelope(raw: unknown): { ok: true; event: SwarmEventEnvelope } | { ok: false; error: string } {
  if (!raw || typeof raw !== "object") return { ok: false, error: "Body must be a JSON object" };
  const obj = raw as Record<string, unknown>;
  const eventId = typeof obj.event_id === "string" ? obj.event_id : "";
  const ts = typeof obj.timestamp_utc === "string" ? obj.timestamp_utc : "";
  const eventType = typeof obj.event_type === "string" ? obj.event_type : "";
  const priority = obj.priority as SwarmEventEnvelope["priority"];
  const source = obj.source as Record<string, unknown> | undefined;

  if (eventId.length < 8) return { ok: false, error: "event_id must be at least 8 characters" };
  if (!ts) return { ok: false, error: "timestamp_utc is required" };
  if (!eventType) return { ok: false, error: "event_type is required" };
  if (!["low", "normal", "high", "critical"].includes(priority)) {
    return { ok: false, error: "priority must be low|normal|high|critical" };
  }
  if (!source || typeof source.adapter !== "string" || typeof source.device_or_service_id !== "string") {
    return { ok: false, error: "source.adapter and source.device_or_service_id are required" };
  }

  return {
    ok: true,
    event: {
      event_id: eventId,
      idempotency_key: typeof obj.idempotency_key === "string" && obj.idempotency_key
        ? obj.idempotency_key
        : eventId,
      timestamp_utc: ts,
      source: {
        adapter: source.adapter as SwarmEventEnvelope["source"]["adapter"],
        device_or_service_id: source.device_or_service_id,
        location: typeof source.location === "string" ? source.location : undefined,
      },
      event_type: eventType,
      priority,
      requires_actuation: Boolean(obj.requires_actuation),
      payload: (obj.payload && typeof obj.payload === "object")
        ? (obj.payload as Record<string, unknown>)
        : {},
    },
  };
}

function normalizeHomeAssistantPayload(raw: Record<string, unknown>): SwarmEventEnvelope {
  const entityId = String(raw.entity_id ?? "unknown.entity");
  const domain = entityId.includes(".") ? entityId.split(".")[0] : "unknown";
  const newState = String(raw.new_state ?? raw.state ?? "unknown");
  const ts = typeof raw.timestamp_utc === "string" ? raw.timestamp_utc : new Date().toISOString();
  const requiresActuation = Boolean(raw.requested_service) || ACTUATION_DOMAINS.has(domain);
  const eventId = typeof raw.event_id === "string" && raw.event_id.length >= 8
    ? raw.event_id
    : `ha-${crypto.randomUUID()}`;

  return {
    event_id: eventId,
    idempotency_key: typeof raw.idempotency_key === "string" && raw.idempotency_key
      ? raw.idempotency_key
      : `${entityId}:${newState}:${ts.slice(0, 16)}`,
    timestamp_utc: ts,
    source: {
      adapter: "home_assistant",
      device_or_service_id: entityId,
      location: typeof raw.area === "string" ? raw.area : undefined,
    },
    event_type: `iot.${domain}.${requiresActuation ? "actuation_request" : "state_changed"}`,
    priority: (raw.priority as SwarmEventEnvelope["priority"]) ?? (requiresActuation ? "high" : "normal"),
    requires_actuation: requiresActuation,
    payload: {
      entity_id: entityId,
      old_state: raw.old_state ?? null,
      new_state: newState,
      requested_service: raw.requested_service ?? null,
      service_data: raw.service_data ?? null,
      attributes: raw.attributes ?? {},
    },
  };
}

async function persistToSupabase(env: Env, evt: SwarmEventEnvelope, trustTier: 0 | 1 | 2): Promise<Response> {
  const status = trustTier === 2 ? "pending_approval" : "ingested";
  const headers = {
    apikey: env.SUPABASE_SERVICE_ROLE_KEY,
    authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    "content-type": "application/json",
    prefer: "resolution=ignore-duplicates,return=representation",
  };

  const insertRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/swarm_events?on_conflict=idempotency_key`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({
        event_id: evt.event_id,
        idempotency_key: evt.idempotency_key,
        timestamp_utc: evt.timestamp_utc,
        adapter: evt.source.adapter,
        device_or_service_id: evt.source.device_or_service_id,
        location: evt.source.location ?? null,
        event_type: evt.event_type,
        priority: evt.priority,
        trust_tier: trustTier,
        requires_actuation: evt.requires_actuation,
        status,
        payload: evt.payload,
      }),
    }
  );

  if (!insertRes.ok) {
    const detail = await insertRes.text();
    return jsonResponse({ error: "Supabase insert failed", status: insertRes.status, detail }, 502);
  }

  const rows = (await insertRes.json()) as Array<{ id: string }>;
  if (!rows.length) {
    return jsonResponse({ status: "duplicate_ignored", idempotency_key: evt.idempotency_key }, 200);
  }

  const eventRowId = rows[0].id;
  let approvalId: string | null = null;

  if (trustTier === 2) {
    const appRes = await fetch(`${env.SUPABASE_URL}/rest/v1/swarm_approvals`, {
      method: "POST",
      headers: { ...headers, prefer: "return=representation" },
      body: JSON.stringify({
        event_row_id: eventRowId,
        requested_action: evt.payload,
        decision: "pending",
      }),
    });
    if (appRes.ok) {
      const appRows = (await appRes.json()) as Array<{ id: string }>;
      approvalId = appRows[0]?.id ?? null;
    }
  }

  return jsonResponse(
    {
      status,
      event_row_id: eventRowId,
      event_id: evt.event_id,
      trust_tier: trustTier,
      approval_id: approvalId,
    },
    202
  );
}

async function handleApprovalDecision(
  env: Env,
  approvalId: string,
  req: Request
): Promise<Response> {
  const auth = req.headers.get("authorization") ?? "";
  if (!env.APPROVAL_API_TOKEN || !timingSafeEqualHex(auth, `Bearer ${env.APPROVAL_API_TOKEN}`)) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  const body = (await req.json()) as { decision?: string; decided_by?: string };
  if (body.decision !== "approved" && body.decision !== "rejected") {
    return jsonResponse({ error: "decision must be 'approved' or 'rejected'" }, 400);
  }

  const headers = {
    apikey: env.SUPABASE_SERVICE_ROLE_KEY,
    authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    "content-type": "application/json",
    prefer: "return=representation",
  };

  const patchRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/swarm_approvals?id=eq.${encodeURIComponent(approvalId)}&decision=eq.pending`,
    {
      method: "PATCH",
      headers,
      body: JSON.stringify({
        decision: body.decision,
        decided_by: body.decided_by ?? "owner",
        decided_at: new Date().toISOString(),
      }),
    }
  );

  if (!patchRes.ok) {
    return jsonResponse({ error: "Failed to update approval", detail: await patchRes.text() }, 502);
  }

  const updated = (await patchRes.json()) as Array<{
    id: string;
    event_row_id: string;
    requested_action: Record<string, unknown>;
  }>;
  if (!updated.length) {
    return jsonResponse({ error: "Approval not found or already decided" }, 404);
  }

  let haResult: unknown = null;
  if (
    body.decision === "approved" &&
    env.HA_BASE_URL &&
    env.HA_LONG_LIVED_TOKEN &&
    typeof updated[0].requested_action?.requested_service === "string"
  ) {
    const svc = updated[0].requested_action.requested_service;
    const [domain, service] = svc.split(".");
    if (domain && service) {
      const haRes = await fetch(
        `${env.HA_BASE_URL.replace(/\/+$/, "")}/api/services/${encodeURIComponent(domain)}/${encodeURIComponent(service)}`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.HA_LONG_LIVED_TOKEN}`,
            "content-type": "application/json",
          },
          body: JSON.stringify(updated[0].requested_action.service_data ?? {}),
        }
      );
      haResult = { ok: haRes.ok, status: haRes.status };
    }
  }

  await fetch(
    `${env.SUPABASE_URL}/rest/v1/swarm_events?id=eq.${encodeURIComponent(updated[0].event_row_id)}`,
    {
      method: "PATCH",
      headers,
      body: JSON.stringify({ status: body.decision === "approved" ? "executed" : "rejected" }),
    }
  );

  return jsonResponse({
    approval_id: approvalId,
    decision: body.decision,
    home_assistant_dispatch: haResult,
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ ok: true, service: "shadow-swarm-iot-bridge", version: "1.0.0" });
    }

    if (request.method === "POST" && url.pathname.startsWith("/approvals/") && url.pathname.endsWith("/decision")) {
      const parts = url.pathname.split("/").filter(Boolean);
      return handleApprovalDecision(env, parts[1], request);
    }

    if (request.method === "POST" && (url.pathname === "/events/webhook" || url.pathname === "/events/home-assistant")) {
      const rawBody = await request.text();
      const sigOk = await verifyHmacSha256(
        env.SWARM_HMAC_SECRET,
        rawBody,
        request.headers.get("x-swarm-signature")
      );
      if (!sigOk) {
        return jsonResponse({ error: "Invalid or missing X-Swarm-Signature" }, 401);
      }

      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(rawBody) as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: "Malformed JSON body" }, 400);
      }

      let envelope: SwarmEventEnvelope;
      if (url.pathname === "/events/home-assistant") {
        envelope = normalizeHomeAssistantPayload(parsed);
      } else {
        const v = validateEnvelope(parsed);
        if (!v.ok) {
          return jsonResponse({ error: v.error }, 400);
        }
        envelope = v.event;
      }

      const trustTier = classifyTrustTier(envelope);
      return persistToSupabase(env, envelope, trustTier);
    }

    return jsonResponse({ error: "Not found" }, 404);
  },
};
