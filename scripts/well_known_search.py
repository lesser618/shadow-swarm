#!/usr/bin/env python3
"""Minimal stdlib CLI for /.well-known/search Markdown chunk retrieval."""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

SECTION_RE = re.compile(r"(?m)^##\s+([^\n]+?)\s+\(score:\s*([0-9.]+)\)\s*$")
USER_AGENT = "shadow-swarm-task-scout/1.0"


def estimate_tokens(text: str) -> int:
    return 0 if not text else (len(text) + 3) // 4


def _validate_http_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Only http:// and https:// URLs are permitted: {url!r}")
    return url


def build_search_url(domain: str, query: str) -> str:
    base = domain.strip().rstrip("/")
    if "://" not in base:
        base = f"https://{base}"
    _validate_http_url(base)
    return f"{base}/.well-known/search?{urllib.parse.urlencode({'q': query.strip()})}"


def _fetch_text(url: str, accept: str, timeout: float = 10.0) -> str:
    _validate_http_url(url)
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read().decode("utf-8", errors="replace")


def parse_search_markdown(
    markdown: str, top_k: int = 3, max_tokens: int = 1024
) -> list[dict[str, Any]]:
    text = markdown.strip()
    if not text or text == "No results found.":
        return []
    matches = list(SECTION_RE.finditer(text))
    chunks: list[dict[str, Any]] = []
    max_chars = max_tokens * 4
    if matches:
        for idx, m in enumerate(matches[:top_k]):
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
            raw_chunk = re.sub(r"\n---\s*$", "", text[m.start() : end]).strip()
            capped = raw_chunk[:max_chars].rstrip()
            chunks.append(
                {
                    "source": m.group(1).strip(),
                    "score": float(m.group(2)),
                    "tokens": estimate_tokens(capped),
                    "markdown": capped,
                }
            )
        return chunks
    for idx, block in enumerate(re.split(r"\n---\n", text)[:top_k]):
        capped = block.strip()[:max_chars].rstrip()
        if capped:
            chunks.append(
                {"source": f"chunk-{idx + 1}", "score": 1.0, "tokens": estimate_tokens(capped), "markdown": capped}
            )
    return chunks


def search_well_known(
    domain: str, query: str, top_k: int = 3, max_tokens: int = 1024, timeout: float = 10.0
) -> dict[str, Any]:
    url = build_search_url(domain, query)
    raw_md = _fetch_text(url, "text/markdown, text/plain;q=0.9", timeout=timeout)
    chunks = parse_search_markdown(raw_md, top_k=top_k, max_tokens=max_tokens)
    return {
        "endpoint": url,
        "query": query,
        "chunks_returned": len(chunks),
        "total_chunk_tokens": sum(c["tokens"] for c in chunks),
        "chunks": chunks,
    }


def compare_token_budget(
    domain: str,
    query: str,
    raw_page_url: str,
    top_k: int = 3,
    max_tokens: int = 1024,
    timeout: float = 10.0,
) -> dict[str, Any]:
    res = search_well_known(domain, query, top_k=top_k, max_tokens=max_tokens, timeout=timeout)
    raw_html = _fetch_text(raw_page_url, "text/html", timeout=timeout)
    html_tokens = estimate_tokens(raw_html)
    chunk_tokens = res["total_chunk_tokens"]
    reduction = round((1.0 - (chunk_tokens / max(1, html_tokens))) * 100.0, 2)
    return {
        **res,
        "raw_page_url": raw_page_url,
        "raw_html_tokens": html_tokens,
        "token_reduction_pct": reduction,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Query /.well-known/search for top-k Markdown chunks.")
    p.add_argument("domain", help="Target domain or base URL exposing /.well-known/search")
    p.add_argument("query", help="Natural-language or keyword search query")
    p.add_argument("--top-k", type=int, default=3, help="Max chunks to return (default: 3)")
    p.add_argument("--max-tokens", type=int, default=1024, help="Max tokens per chunk (default: 1024)")
    p.add_argument("--compare-url", help="Optional full HTML URL to measure token reduction percentage")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    args = p.parse_args(argv)
    try:
        data = (
            compare_token_budget(args.domain, args.query, args.compare_url, args.top_k, args.max_tokens)
            if args.compare_url
            else search_well_known(args.domain, args.query, args.top_k, args.max_tokens)
        )
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    except urllib.error.HTTPError as exc:
        retry_after = exc.headers.get("Retry-After")
        exc.close()
        err = {"error": str(exc), "status": exc.code, "retry_after": retry_after}
        print(json.dumps(err), file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(json.dumps({"error": str(exc.reason)}), file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(data, indent=2))
    else:
        print("\n\n---\n\n".join(c["markdown"] for c in data["chunks"]) or "No results found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
