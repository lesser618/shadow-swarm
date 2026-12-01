# Shadow Swarm — Real-Time Webhook & IoT Event Bridge

Drop-in extension for `shadow-swarm-antigravity-kit` connecting **Home Assistant / MQTT / internet webhooks** -> **Cloudflare Workers (HMAC-verified + Trust-Tier gated)** -> **Supabase Postgres (RLS-hardened event & approval log)**.

## 1. Unzip Into Your Shadow Swarm Repo

```bash
cd ~/projects/shadow-swarm
unzip -o ~/Downloads/shadow-swarm-iot-bridge.zip -d .
```

## 2. Apply Supabase Schema (With RLS + Rollback)

Run `bridge/supabase/migrations/001_shadow_swarm_events.sql` in your Supabase SQL Editor (or via `supabase db push`).
- **Rollback**: Run `bridge/supabase/migrations/001_shadow_swarm_events_rollback.sql`.

## 3. Configure & Deploy the Cloudflare Worker

```bash
cd bridge/cloudflare-worker
npm install
# On Windows ARM64 (win32-arm64), install the Prism-compatible x64 workerd binary if skipped by npm optionalDependencies:
# npm install "@cloudflare/workerd-windows-64@$(node -p "require('./node_modules/workerd/package.json').version")" --force --no-save
cp .dev.vars.example .dev.vars   # fill in your secrets locally (never commit .dev.vars)
npm run typecheck
npx wrangler dev                 # local test on http://127.0.0.1:8787
```

For production deployment:
```bash
npx wrangler secret put SWARM_HMAC_SECRET
npx wrangler secret put APPROVAL_API_TOKEN
npx wrangler secret put SUPABASE_URL
npx wrangler secret put SUPABASE_SERVICE_ROLE_KEY
npx wrangler deploy
```

## 4. Test Locally & Verify Agent Config

```bash
# Run built-in relay unit tests (HMAC, Tier 0 vs Tier 2 gating, dry-run)
python3 bridge/local/ha_event_relay.py self-test

# Simulate a Home Assistant Tier-2 lock request (dry-run)
python3 bridge/local/ha_event_relay.py send-ha \
  --entity-id lock.front_door \
  --state unlocked \
  --service lock.unlock \
  --secret "dev-secret" \
  --dry-run

# Re-validate all Antigravity agents including iot-home-bridge.md
python3 scripts/swarm_ctl.py validate
```

## 5. Approve or Reject a Pending Tier-2 Actuation

```bash
curl -X POST "https://<your-worker>.workers.dev/approvals/<APPROVAL_ID>/decision" \
  -H "Authorization: Bearer <APPROVAL_API_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"decision":"approved","decided_by":"lucas"}'
```
