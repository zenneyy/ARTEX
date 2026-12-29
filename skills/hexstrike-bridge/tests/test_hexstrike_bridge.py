import http.server
import json
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import hexstrike_bridge


class _MockHexStrikeHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"healthy"}')
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        if self.path == "/api/tools/subfinder" and body.get("raw_len"):
            n = int(body["raw_len"])
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(("A" * n).encode("utf-8"))
            return
        if self.path == "/api/tools/subfinder" and body.get("err_len"):
            n = int(body["err_len"])
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(("E" * n).encode("utf-8"))
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"ok": True, "path": self.path, "echo_target": body.get("url")}).encode("utf-8"))

    def log_message(self, *args, **kwargs):
        pass


class TestHexStrikeBridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _MockHexStrikeHandler)
        cls.port = cls.srv.server_port
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_blocks_dangerous_routes_and_simulated_stubs(self):
        for bad in (
            "/api/command",
            "/api/files/read",
            "/api/python/eval",
            "/api/tools/burpsuite",
            "/api/tools/burpsuite_scan",
            "/api/tools/../command",
            "/api/tools/%2e%2e/command",
            "/api/tools/%252e%252e/files/read",
            "/api/tools/%2525252e%2525252e/command",
            "/api/tools/katana?next=/api/command",
            "/api/tools/katana#frag",
            "/api/intelligence/zero_day_research",
            "/api/vuln-intel/threat-feeds",
            "/api/intelligence/dashboard",
            "/api/error-recovery/test",
        ):
            with self.assertRaises(ValueError, msg=f"expected block for {bad}"):
                hexstrike_bridge.validate_bridge_endpoint(bad)

    def test_blocks_non_loopback_server_and_ssrf_target(self):
        with self.assertRaises(ValueError):
            hexstrike_bridge.is_loopback_base_url("http://10.0.0.5:8888")
        for bad_srv in (
            "http://127.0.0.1:8888/api/command",
            "http://127.0.0.1:8888/?a=1",
        ):
            with self.assertRaises(ValueError, msg=f"expected server_url injection {bad_srv} rejected"):
                hexstrike_bridge.is_loopback_base_url(bad_srv)
        with self.assertRaises(ValueError):
            hexstrike_bridge.call_hexstrike_bridge(
                "/api/tools/katana",
                {"url": "http://169.254.169.254/latest/meta-data/"},
                server_url=f"http://127.0.0.1:{self.port}",
            )

    def test_allows_scoped_loopback_tool_call(self):
        res = hexstrike_bridge.call_hexstrike_bridge(
            "/api/tools/katana",
            {"url": "https://example.com/api"},
            server_url=f"http://127.0.0.1:{self.port}",
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["result"]["echo_target"], "https://example.com/api")

    def test_blocks_extended_target_fields_and_dry_run_active_routes(self):
        for field in ("rhost", "webhook_url", "oob_url"):
            with self.assertRaises(ValueError, msg=f"expected SSRF block for {field}"):
                hexstrike_bridge.call_hexstrike_bridge(
                    "/api/tools/katana",
                    {field: "http://169.254.169.254/latest/meta-data/"},
                    server_url=f"http://127.0.0.1:{self.port}",
                )
        with self.assertRaises(ValueError):
            hexstrike_bridge.call_hexstrike_bridge(
                "/api/tools/katana",
                {"cidr": "169.254.0.0/16"},
                server_url=f"http://127.0.0.1:{self.port}",
            )
        prev_dry = os.environ.get("ARTEX_PROGRAM_DRY_RUN")
        os.environ["ARTEX_PROGRAM_DRY_RUN"] = "1"
        try:
            with self.assertRaises(ValueError):
                hexstrike_bridge.call_hexstrike_bridge(
                    "/api/tools/nuclei",
                    {"url": "https://example.com"},
                    server_url=f"http://127.0.0.1:{self.port}",
                )
            hres = hexstrike_bridge.call_hexstrike_bridge(
                "/health",
                server_url=f"http://127.0.0.1:{self.port}",
            )
            self.assertEqual(hres["status"], "ok")
            self.assertEqual(hres["result"]["status"], "healthy")
        finally:
            if prev_dry is None:
                os.environ.pop("ARTEX_PROGRAM_DRY_RUN", None)
            else:
                os.environ["ARTEX_PROGRAM_DRY_RUN"] = prev_dry

    def test_truncate_limit_zero_is_unlimited_and_positive_truncates(self):
        prev_lim = os.environ.get("ARTEX_TRUNCATE_LIMIT")
        try:
            os.environ["ARTEX_TRUNCATE_LIMIT"] = "0"
            res_raw = hexstrike_bridge.call_hexstrike_bridge(
                "/api/tools/subfinder",
                {"raw_len": 5000},
                server_url=f"http://127.0.0.1:{self.port}",
            )
            self.assertEqual(len(res_raw["result"]["raw"]), 5000)

            res_err = hexstrike_bridge.call_hexstrike_bridge(
                "/api/tools/subfinder",
                {"err_len": 3000},
                server_url=f"http://127.0.0.1:{self.port}",
            )
            self.assertEqual(len(res_err["error"]), 3000)

            os.environ["ARTEX_TRUNCATE_LIMIT"] = "64"
            res_cap = hexstrike_bridge.call_hexstrike_bridge(
                "/api/tools/subfinder",
                {"raw_len": 500},
                server_url=f"http://127.0.0.1:{self.port}",
            )
            self.assertEqual(len(res_cap["result"]["raw"]), 64)
        finally:
            if prev_lim is None:
                os.environ.pop("ARTEX_TRUNCATE_LIMIT", None)
            else:
                os.environ["ARTEX_TRUNCATE_LIMIT"] = prev_lim


if __name__ == "__main__":
    unittest.main()
