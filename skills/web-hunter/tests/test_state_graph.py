#!/usr/bin/env python3
"""
skills/web-hunter/tests/test_state_graph.py
Unit tests for State-Space Graph Crawler, DOM normalizer, and destructive action filtering.
"""

import unittest
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
from state_graph_crawler import StructuralDOMNormalizer, StateGraphCrawler, DESTRUCTIVE_PATTERNS


class TestStateGraphCrawler(unittest.TestCase):

    def test_dom_normalization_removes_volatile_attributes(self):
        html_raw = """
        <html>
            <head><script>console.log('init');</script><style>.test { color: red; }</style></head>
            <body>
                <div class="css-1a2b3c sc-fzoLsD dynamic-btn" id="usr_12345" style="margin-top: 10px;" data-reactid="1.2.3">
                    <h1>Welcome User</h1>
                    <p>Updated 3 minutes ago</p>
                    <button class="chakra-button css-xyz987" aria-label="Settings">Configure</button>
                </div>
            </body>
        </html>
        """
        normalized = StructuralDOMNormalizer.normalize(html_raw)
        # Verify script and style stripped
        self.assertNotIn("console.log", normalized)
        self.assertNotIn("color: red", normalized)
        # Verify volatile attributes stripped
        self.assertNotIn("css-1a2b3c", normalized)
        self.assertNotIn("usr_12345", normalized)
        self.assertNotIn("data-reactid", normalized)
        # Verify relative timestamp is stripped/abstracted into structural token skeleton
        self.assertNotIn("3 minutes ago", normalized)
        self.assertIn("<p>[T_2]</p>", normalized)

    def test_dom_hash_stability(self):
        html_1 = '<div><p>2 minutes ago</p><button class="css-hash1">Save</button></div>'
        html_2 = '<div><p>5 minutes ago</p><button class="css-hash2">Save</button></div>'
        norm_1 = StructuralDOMNormalizer.normalize(html_1)
        norm_2 = StructuralDOMNormalizer.normalize(html_2)
        hash_1 = StructuralDOMNormalizer.compute_dom_hash(norm_1, "/settings")
        hash_2 = StructuralDOMNormalizer.compute_dom_hash(norm_2, "/settings")
        self.assertEqual(hash_1, hash_2, "DOM hashes must be stable across dynamic text/class changes")

    def test_destructive_patterns_trap1(self):
        crawler = StateGraphCrawler("https://target.local")
        self.assertTrue(crawler.is_destructive_action("Log Out", "button"))
        self.assertTrue(crawler.is_destructive_action("Sign out of all sessions", "a"))
        self.assertTrue(crawler.is_destructive_action("Delete Account", "button"))
        self.assertTrue(crawler.is_destructive_action("Revoke API Key", "button"))
        self.assertTrue(crawler.is_destructive_action("Leave Organization", "button"))
        self.assertTrue(crawler.is_destructive_action("Cancel Subscription", "button"))

        # Non-destructive actions must pass
        self.assertFalse(crawler.is_destructive_action("Generate API Key", "button"))
        self.assertFalse(crawler.is_destructive_action("Save Profile", "button"))
        self.assertFalse(crawler.is_destructive_action("View Invoices", "a"))

    def test_crawler_graph_structure(self):
        import http.server
        import socketserver
        import threading

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/app/dashboard":
                    body = b"<html><title>Dashboard</title><main><h2>Dashboard</h2><a href='/logout'>Log Out</a><script>fetch('/api/v1/user/profile')</script></main></html>"
                else:
                    body = b"<html><title>Landing</title><main><h1>App</h1><a href='/app/dashboard'>Enter App</a><form action='/search' method='GET'><input name='q'/></form></main></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _TCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        srv = _TCPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        prev = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            crawler = StateGraphCrawler(f"http://127.0.0.1:{port}/")
            res = crawler._run_urllib_fallback()
            self.assertGreaterEqual(res["total_states"], 2)
            self.assertGreaterEqual(res["total_transitions"], 2)
            self.assertGreaterEqual(len(res["destructive_edges_blocked"]), 1)
            self.assertGreaterEqual(res["total_api_endpoints"], 1)
            # Also exercise public run() entrypoint cleanly (fallback or Playwright)
            run_crawler = StateGraphCrawler(f"http://127.0.0.1:{port}/")
            run_res = run_crawler.run()
            self.assertGreaterEqual(run_res["total_states"], 1)
            self.assertGreaterEqual(len(run_res.get("forms", [])), 1)
        finally:
            srv.shutdown()
            srv.server_close()
            if prev is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = prev


if __name__ == "__main__":
    unittest.main()
