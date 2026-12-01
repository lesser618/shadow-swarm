-- Shadow Swarm Real-Time Event Bus & Tier-2 Approval Schema (Supabase / Postgres)
-- Apply via Supabase MCP (`apply_migration`), Supabase SQL Editor, or `supabase db push`.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS public.swarm_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    timestamp_utc TIMESTAMPTZ NOT NULL,
    adapter TEXT NOT NULL CHECK (adapter IN ('mqtt', 'home_assistant', 'webhook', 'browser', 'workspace')),
    device_or_service_id TEXT NOT NULL,
    location TEXT,
    event_type TEXT NOT NULL,
    priority TEXT NOT NULL CHECK (priority IN ('low', 'normal', 'high', 'critical')),
    trust_tier SMALLINT NOT NULL CHECK (trust_tier IN (0, 1, 2)),
    requires_actuation BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL CHECK (status IN ('ingested', 'pending_approval', 'approved', 'rejected', 'executed', 'failed')),
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.swarm_approvals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_row_id UUID NOT NULL REFERENCES public.swarm_events(id) ON DELETE CASCADE,
    requested_action JSONB NOT NULL DEFAULT '{}'::jsonb,
    decision TEXT NOT NULL DEFAULT 'pending' CHECK (decision IN ('pending', 'approved', 'rejected')),
    decided_by TEXT,
    decided_at TIMESTAMPTZ,
    execution_result JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_swarm_events_status_created
    ON public.swarm_events (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_swarm_events_adapter_type
    ON public.swarm_events (adapter, event_type);

CREATE INDEX IF NOT EXISTS idx_swarm_approvals_event_row_id
    ON public.swarm_approvals (event_row_id);

CREATE INDEX IF NOT EXISTS idx_swarm_approvals_pending
    ON public.swarm_approvals (decision, created_at DESC);

-- Security Hardening: Enable Row Level Security (RLS) on both tables
ALTER TABLE public.swarm_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.swarm_approvals ENABLE ROW LEVEL SECURITY;

-- Deny all anon and unprivileged/anonymous authenticated users; allow read-only access
-- strictly to non-anonymous sessions carrying app_metadata.swarm_role = 'owner'.
-- (Cloudflare Worker uses SUPABASE_SERVICE_ROLE_KEY which bypasses RLS for controlled writes.)
CREATE POLICY "owner_read_swarm_events"
    ON public.swarm_events
    FOR SELECT
    TO authenticated
    USING (
        COALESCE(((SELECT auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
        AND ((SELECT auth.jwt()) -> 'app_metadata' ->> 'swarm_role') = 'owner'
    );

CREATE POLICY "owner_read_swarm_approvals"
    ON public.swarm_approvals
    FOR SELECT
    TO authenticated
    USING (
        COALESCE(((SELECT auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
        AND ((SELECT auth.jwt()) -> 'app_metadata' ->> 'swarm_role') = 'owner'
    );
