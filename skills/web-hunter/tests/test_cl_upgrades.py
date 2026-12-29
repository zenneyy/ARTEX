import http.server
import os
import socketserver
import sys
import threading
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import auth_matrix  # noqa: E402
import intruder_engine  # noqa: E402


class _DiffAuthHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        xorig = self.headers.get("X-Original-URL", "")
        if "admin" in auth:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"secret":"admin_data_ok"}')
            return
        if xorig == "/admin/panel":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"secret":"admin_data_ok"}')
            return
        self.send_response(403)
        self.end_headers()
        self.wfile.write(b"forbidden")


class TestWebClosedLoopUpgrades(unittest.TestCase):
    def test_auth_matrix_catches_header_override_bypass_after_403(self):
        old_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            with socketserver.TCPServer(("127.0.0.1", 0), _DiffAuthHandler) as httpd:
                port = httpd.server_address[1]
                th = threading.Thread(target=httpd.serve_forever, daemon=True)
                th.start()
                try:
                    eng = auth_matrix.AuthMatrixEngine(
                        endpoints=[f"http://127.0.0.1:{port}/admin/panel"],
                        roles_config={
                            "roles": {
                                "user_a": {"headers": {"Authorization": "Bearer admin"}, "privilege_tier": 2},
                                "user_b": {"headers": {"Authorization": "Bearer user"}, "privilege_tier": 1},
                            }
                        },
                        timeout=5,
                    )
                    res = eng.run()
                    ev = res["matrix"][0]["role_evaluations"]["user_b"]
                    self.assertEqual(ev["access_state"], "VULNERABLE_AUTH_BYPASS_DIFFERENTIAL")
                    self.assertEqual(ev["severity"], "CRITICAL")
                finally:
                    httpd.shutdown()
        finally:
            if old_internal is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = old_internal

    def test_intruder_new_transforms(self):
        mixed = intruder_engine.apply_payload_transform("' OR 1=1", "url_case_mix")
        self.assertNotEqual(mixed, "' OR 1=1")
        padded = intruder_engine.apply_payload_transform("admin", "null_byte_pad")
        self.assertEqual(padded, "%00admin%00")

    def test_intruder_respects_tier1_low_max_requests(self):
        class _CountingHandler(http.server.BaseHTTPRequestHandler):
            count = 0
            def log_message(self, fmt, *args):
                return
            def do_GET(self):
                _CountingHandler.count += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

        old_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        old_max = os.environ.get("ARTEX_INTRUDER_MAX_REQUESTS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        os.environ["ARTEX_INTRUDER_MAX_REQUESTS"] = "40"
        try:
            with socketserver.TCPServer(("127.0.0.1", 0), _CountingHandler) as httpd:
                port = httpd.server_address[1]
                th = threading.Thread(target=httpd.serve_forever, daemon=True)
                th.start()
                try:
                    payloads = [f"p{i}" for i in range(120)]
                    res = intruder_engine.run_intruder_attack({
                        "raw_request": f"GET /?q=\u00a71\u00a7 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
                        "target_host": "127.0.0.1",
                        "target_port": port,
                        "use_https": False,
                        "payload_sets": [payloads],
                        "allow_private_lab": True,
                    })
                    self.assertNotIn("error", res)
                    # Baseline + <= 40 attack requests (must NOT be clamped upward to 250)
                    self.assertEqual(res.get("total_requests_sent"), 40)
                    self.assertEqual(_CountingHandler.count, 41)
                    self.assertLessEqual(len(res.get("interesting_results") or []), 40)
                finally:
                    httpd.shutdown()
        finally:
            if old_internal is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = old_internal
            if old_max is None:
                os.environ.pop("ARTEX_INTRUDER_MAX_REQUESTS", None)
            else:
                os.environ["ARTEX_INTRUDER_MAX_REQUESTS"] = old_max

    def test_state_graph_crawler_honors_crawler_max_pages_env_and_checkpoint(self):
        import tempfile
        import state_graph_crawler

        old_pages = os.environ.get("ARTEX_CRAWLER_MAX_PAGES")
        os.environ["ARTEX_CRAWLER_MAX_PAGES"] = "75"
        try:
            c = state_graph_crawler.StateGraphCrawler("https://example.com/")
            self.assertEqual(c.max_states, 75)
            with tempfile.TemporaryDirectory() as tmp:
                out_f = os.path.join(tmp, "graph.json")
                c.output_path = out_f
                c.nodes["s1"] = {"state_id": "s1", "url": "https://example.com/"}
                c._flush_checkpoint(force=True)
                self.assertTrue(os.path.exists(out_f))
        finally:
            if old_pages is None:
                os.environ.pop("ARTEX_CRAWLER_MAX_PAGES", None)
            else:
                os.environ["ARTEX_CRAWLER_MAX_PAGES"] = old_pages

    def test_auth_matrix_stealth_429_retry(self):
        attempts = {"n": 0}

        class _RateThenAuthHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return
            def do_GET(self):
                attempts["n"] += 1
                if attempts["n"] <= 2:
                    self.send_response(429)
                    self.send_header("Retry-After", "0")
                    self.end_headers()
                    self.wfile.write(b"rate limited")
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"secret":"admin_data_ok"}')

        old_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        old_bmin = os.environ.get("ARTEX_STEALTH_BACKOFF_MIN_MS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        os.environ["ARTEX_STEALTH_BACKOFF_MIN_MS"] = "250"
        try:
            with socketserver.TCPServer(("127.0.0.1", 0), _RateThenAuthHandler) as httpd:
                port = httpd.server_address[1]
                th = threading.Thread(target=httpd.serve_forever, daemon=True)
                th.start()
                try:
                    resp = auth_matrix.send_http_request(f"http://127.0.0.1:{port}/api/me", "GET", {}, timeout=5)
                    self.assertEqual(resp["status_code"], 200)
                    self.assertEqual(attempts["n"], 3)
                finally:
                    httpd.shutdown()
        finally:
            if old_internal is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = old_internal
            if old_bmin is None:
                os.environ.pop("ARTEX_STEALTH_BACKOFF_MIN_MS", None)
            else:
                os.environ["ARTEX_STEALTH_BACKOFF_MIN_MS"] = old_bmin

    def test_burp_status_proxy_only_vs_ready(self):
        import burp_mcp_server

        orig_proxy = burp_mcp_server.check_burp_proxy_health
        orig_rest = burp_mcp_server.check_burp_rest_health
        orig_mcp = burp_mcp_server._discover_official_burp_mcp
        try:
            burp_mcp_server.check_burp_proxy_health = lambda: (True, "http://127.0.0.1:8080", 200, "")
            burp_mcp_server.check_burp_rest_health = lambda: (False, "http://127.0.0.1:1337", 0, 0, "down")
            burp_mcp_server._discover_official_burp_mcp = lambda: (False, "", [], "down")
            res = burp_mcp_server.handle_burp_status({"refresh_mcp_tools": True})
            self.assertEqual(res["status"], "proxy_only")

            burp_mcp_server.check_burp_rest_health = lambda: (True, "http://127.0.0.1:1337", 200, 10, "")
            res2 = burp_mcp_server.handle_burp_status({"refresh_mcp_tools": True})
            self.assertEqual(res2["status"], "ready")

            burp_mcp_server.check_burp_proxy_health = lambda: (False, "http://127.0.0.1:8080", 0, "down")
            burp_mcp_server.check_burp_rest_health = lambda: (False, "http://127.0.0.1:1337", 0, 0, "down")
            res3 = burp_mcp_server.handle_burp_status({"refresh_mcp_tools": True})
            self.assertEqual(res3["status"], "offline")
        finally:
            burp_mcp_server.check_burp_proxy_health = orig_proxy
            burp_mcp_server.check_burp_rest_health = orig_rest
            burp_mcp_server._discover_official_burp_mcp = orig_mcp

    def test_unlimited_crawler_intruder_lockout_and_frontier_dedup(self):
        import spa_crawler
        import state_graph_crawler

        old_pages = os.environ.get("ARTEX_CRAWLER_MAX_PAGES")
        old_depth = os.environ.get("ARTEX_CRAWLER_MAX_DEPTH")
        old_pat = os.environ.get("ARTEX_FRONTIER_PATTERN_MAX")
        os.environ["ARTEX_CRAWLER_MAX_PAGES"] = "0"
        os.environ["ARTEX_CRAWLER_MAX_DEPTH"] = "0"
        os.environ["ARTEX_FRONTIER_PATTERN_MAX"] = "2"
        try:
            spa = spa_crawler.SPACrawler("https://example.com/")
            self.assertEqual(spa.max_pages, 0)
            self.assertEqual(spa.max_depth, 0)
            from collections import deque
            q = deque()
            self.assertTrue(spa._enqueue_url(q, "https://example.com/items/1", 1))
            self.assertTrue(spa._enqueue_url(q, "https://example.com/items/2", 1))
            self.assertFalse(spa._enqueue_url(q, "https://example.com/items/3", 1))

            sg = state_graph_crawler.StateGraphCrawler("https://example.com/")
            self.assertEqual(sg.max_states, 0)
            self.assertEqual(sg.max_depth, 0)
            self.assertTrue(sg._under_state_cap())
            self.assertTrue(sg._within_depth(99))
            sq, svis = deque(), set()
            self.assertTrue(sg._enqueue_bfs(sq, svis, "https://example.com/users/10", 1))
            self.assertTrue(sg._enqueue_bfs(sq, svis, "https://example.com/users/11", 1))
            self.assertFalse(sg._enqueue_bfs(sq, svis, "https://example.com/users/12", 1))
        finally:
            for k, orig in [("ARTEX_CRAWLER_MAX_PAGES", old_pages), ("ARTEX_CRAWLER_MAX_DEPTH", old_depth), ("ARTEX_FRONTIER_PATTERN_MAX", old_pat)]:
                if orig is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = orig

    def test_intruder_unlimited_zero_and_lockout_guard(self):
        class _LockoutHandler(http.server.BaseHTTPRequestHandler):
            calls = 0
            def log_message(self, fmt, *args):
                return
            def do_GET(self):
                _LockoutHandler.calls += 1
                self.send_response(423)
                self.end_headers()
                self.wfile.write(b"account locked out")

        old_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        old_max = os.environ.get("ARTEX_INTRUDER_MAX_REQUESTS")
        old_guard = os.environ.get("ARTEX_AUTH_LOCKOUT_GUARD")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        os.environ["ARTEX_INTRUDER_MAX_REQUESTS"] = "0"
        os.environ["ARTEX_AUTH_LOCKOUT_GUARD"] = "1"
        try:
            with socketserver.TCPServer(("127.0.0.1", 0), _LockoutHandler) as httpd:
                port = httpd.server_address[1]
                th = threading.Thread(target=httpd.serve_forever, daemon=True)
                th.start()
                try:
                    payloads = [f"v{i}" for i in range(12)]
                    res = intruder_engine.run_intruder_attack({
                        "raw_request": f"GET /login?u=\u00a71\u00a7 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
                        "target_host": "127.0.0.1",
                        "target_port": port,
                        "use_https": False,
                        "payload_sets": [payloads],
                        "workers": 1,
                        "allow_private_lab": True,
                    })
                    self.assertTrue(res.get("auth_lockout_triggered"))
                    self.assertLess(_LockoutHandler.calls, 13)
                finally:
                    httpd.shutdown()
        finally:
            for k, orig in [("ARTEX_ALLOW_INTERNAL_TARGETS", old_internal), ("ARTEX_INTRUDER_MAX_REQUESTS", old_max), ("ARTEX_AUTH_LOCKOUT_GUARD", old_guard)]:
                if orig is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = orig

    def test_harness_compiler_unlimited_diag_stall_abort(self):
        import tempfile
        sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "build-engine", "scripts")))
        import harness_compiler_loop  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            loop = harness_compiler_loop.HarnessCompilerLoop(
                project_dir=tmp, func_name="foo", analysis_data={"parameters": []}, out_dir=tmp
            )
            loop._generate_harness_source = lambda: "int main() { return 0; }\n"
            loop._compile_harness = lambda: (False, "error: undefined reference to foo")
            loop._diagnose_and_repair = lambda _out: ["noop_fix"]
            res = loop.run_repair_loop(max_rounds=0)
            self.assertTrue(res.get("unlimited"))
            self.assertEqual(res.get("status"), "failed")
            self.assertEqual(res.get("rounds_used"), 2)

    def test_unblocked_cluster_bomb_cookie_split_and_protocol_200_error(self):
        import burp_mcp_server
        import api_protocol_suite
        import race_engine

        # 1. cluster_bomb max_requests=0 does not clamp below cartesian size
        _, vecs = intruder_engine.generate_attack_vectors(
            "GET /?a=§1§&b=§2§ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "cluster_bomb",
            [["x", "y"], ["1", "2", "3"]],
            max_requests=0,
        )
        self.assertEqual(len(vecs), 6)

        # 2. Set-Cookie with Expires=Wed, 21 Oct ... does not break extraction
        val = burp_mcp_server._extract_cookie_from_headers(
            {"Set-Cookie": "sid=abc123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, csrf=tok99; HttpOnly"},
            "csrf",
        )
        self.assertEqual(val, "tok99")

        # 3. UTF-8 header preparation in RaceEngine does not raise UnicodeEncodeError
        re_eng = race_engine.RaceEngine(
            "https://example.com/checkout",
            headers={"X-Custom-Note": "测试-utf8-header"},
            body="id=1",
        )
        old_int = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            host, port, use_ssl, pre_b, last_b = re_eng._prepare_rfc7230_for(
                "http://127.0.0.1:8080/checkout", "POST", {"X-Custom-Note": "测试-utf8"}, "a=1"
            )
            self.assertEqual(host, "127.0.0.1")
            self.assertTrue(len(pre_b) > 0 and len(last_b) == 1)
        finally:
            if old_int is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = old_int

        # 4. Soft-reject HTTP 200 detection in api_protocol_suite
        self.assertTrue(api_protocol_suite._is_soft_auth_reject('{"ok":false,"error":"unauthorized"}'))
        self.assertFalse(api_protocol_suite._is_soft_auth_reject('{"user":"alice","role":"admin"}'))


if __name__ == "__main__":
    unittest.main()
