---
name: research-digest
description: >-
  Compile concise, primary-source technical research briefs with verified URI
  citations, token-disciplined retrieval, and zero local workspace disclosure.
  Use when investigating external specs, APIs, standards, or fulfilling the
  federated research-digest capability.
---

# Research Digest

Standard operating procedure for producing cited, primary-source technical briefs (`Trust Tier 0`, read-only, idempotent).

## When to Use

- Answering technical architecture, protocol, or SDK questions that depend on upstream specifications or official vendor documentation.
- Servicing a peer swarm request under the `research-digest` capability in `protocols/swarm-manifest.json`.
- Preparing a concise evidence brief for `task-scout`, `tool-smith`, or `shadow-orchestrator` before building a new adapter.

## Steps

1. Scope the query to a concrete `topic` and cap sources (`max_sources`, default `5`, max `10`) to keep token usage bounded.
2. Prefer primary sources in strict priority order:
   - Official `/.well-known/search` Markdown passages via `python3 scripts/well_known_search.py <domain> "<query>"` (`<=1,024` tokens per chunk).
   - Connected official documentation MCP tools (such as `supabase_mcp`, `cloudflare_cloudflare`, or `gemini-api-docs`).
   - Upstream RFCs, JSON Schemas, and vendor changelogs.
3. Synthesize findings into a compact `brief_markdown` structure:
   - **Verdict / Key Takeaway** (1-2 sentences).
   - **Verified Facts & Constraints** (version numbers, limits, required headers, breaking changes).
   - **Recommended Pattern** (minimal stdlib-first example or configuration snippet).
4. Attach the exact `citations` URI list corresponding to every claim made in the brief.
5. Enforce federation data minimization: strip any local file paths, environment variables, or private repository context when returning output to an external swarm.

## Gotchas

- Never cite secondary blog summaries when primary upstream docs or schemas are available.
- Never extrapolate unverified CLI flags, API fields, or rate limits from memory; mark unconfirmed gaps explicitly.
- Never include session-specific dates, local user paths, or credentials inside reusable briefs.
