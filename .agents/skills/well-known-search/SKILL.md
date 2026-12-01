---
name: well-known-search
description: >-
  Query /.well-known/search endpoints with Accept: text/markdown to retrieve
  top-3 <=1,024-token Markdown passages instead of fetching full raw HTML pages.
---

# Well-Known Search

Standard operating procedure for token-efficient documentation lookup via `scripts/well_known_search.py`.

## When to Use

- Before fetching full documentation pages from domains exposing `/.well-known/search` (such as Cloudflare Search for Agents sites like `developers.cloudflare.com`).
- Whenever `task-scout` or `shadow-orchestrator` needs primary-source technical passages within a strict `<=3,072` total token budget.

## Steps

1. Query the domain's `/.well-known/search` endpoint for the top 3 Markdown passages (capped at `1,024` tokens per chunk):
   ```bash
   python3 scripts/well_known_search.py developers.cloudflare.com "Markdown for Agents"
   ```
2. Request structured JSON output when downstream tools need chunk scores and token counts:
   ```bash
   python3 scripts/well_known_search.py developers.cloudflare.com "Search for Agents" --format json
   ```
3. Benchmark token savings against a full HTML page when validating a new documentation source:
   ```bash
   python3 scripts/well_known_search.py developers.cloudflare.com "Markdown for Agents" \
     --compare-url https://developers.cloudflare.com/fundamentals/reference/markdown-for-agents/ \
     --format json
   ```

## Gotchas

- If the endpoint returns HTTP `503` (index warming up), respect the `retry_after` value reported on `stderr` rather than tight-loop polling.
- If the domain returns `No results found.`, broaden the keyword query before falling back to full-page retrieval.
