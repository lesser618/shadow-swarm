#!/usr/bin/env python3
"""Unit tests for scripts/well_known_search.py (stdlib-only)."""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import sys
import threading
import unittest
from urllib.parse import parse_qs, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import well_known_search  # noqa: E402


class _SearchHandler(BaseHTTPRequestHandler):
    search_accept: str = ""

    def log_message(self, fmt: str, *args: object) -> None:  # noqa: D401
        return

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/.well-known/search":
            _SearchHandler.search_accept = self.headers.get("Accept", "")
            qs = parse_qs(parsed.query)
            q = (qs.get("q") or [""])[0]
            if q == "unavailable":
                self.send_response(503)
                self.send_header("Retry-After", "15")
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Index warming up")
                return
            if q == "empty":
                body = b"No results found.\n"
            else:
                sections = [
                    f"## docs/section-{i}.md (score: 0.{9 - i}50)\n\nPassage {i} about {q}."
                    for i in range(5)
                ]
                body = (
                    f'# Search results for: "{q}"\n\n' + "\n\n---\n\n".join(sections)
                ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/docs/full-page":
            html = (
                "<html><body>"
                + ("<div>Navigation boilerplate and scripts</div>\n" * 600)
                + "</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(html)
            return

        self.send_response(404)
        self.end_headers()


class TestWellKnownSearch(unittest.TestCase):
    def test_parses_top_3_chunks_and_caps_at_1024_tokens(self) -> None:
        raw = '# Search results for: "q"\n\n' + "\n\n---\n\n".join(
            f"## docs/p{i}.md (score: 0.{9 - i}00)\n\n" + ("word " * 1200)
            for i in range(5)
        )
        chunks = well_known_search.parse_search_markdown(raw, top_k=3, max_tokens=1024)
        self.assertEqual(len(chunks), 3)
        self.assertEqual(chunks[0]["source"], "docs/p0.md")
        self.assertAlmostEqual(chunks[0]["score"], 0.9)
        self.assertTrue(all(c["tokens"] <= 1024 for c in chunks))

    def test_no_results_returns_empty_list(self) -> None:
        self.assertEqual(well_known_search.parse_search_markdown("No results found.\n"), [])
        self.assertEqual(well_known_search.estimate_tokens(""), 0)

    def test_bare_domain_normalizes_to_https(self) -> None:
        url = well_known_search.build_search_url("developers.cloudflare.com", "markdown agents")
        self.assertEqual(
            url, "https://developers.cloudflare.com/.well-known/search?q=markdown+agents"
        )

    def test_rejects_non_http_url_schemes(self) -> None:
        with self.assertRaises(ValueError):
            well_known_search.build_search_url("file:///etc/hosts", "localhost")
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = well_known_search.main(["file:///etc/hosts", "localhost"])
        self.assertEqual(rc, 2)

    def test_live_loopback_search_accept_header_and_html_comparison(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _SearchHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            cmp_res = well_known_search.compare_token_budget(
                base,
                "webhook signature",
                f"{base}/docs/full-page",
                top_k=3,
                max_tokens=1024,
            )
            self.assertIn("text/markdown", _SearchHandler.search_accept)
            self.assertEqual(cmp_res["chunks_returned"], 3)
            self.assertGreater(cmp_res["token_reduction_pct"], 60.0)
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_handles_503_retry_after_without_traceback(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _SearchHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = well_known_search.main([base, "unavailable", "--format", "json"])
            self.assertEqual(rc, 1)
            err_json = json.loads(err_buf.getvalue())
            self.assertEqual(err_json["status"], 503)
            self.assertEqual(err_json["retry_after"], "15")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
