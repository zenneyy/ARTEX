import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread


SCRIPT = str(Path(__file__).resolve().parents[1] / "scripts" / "burp_mcp_server.py")


class _MockBurpHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/v0.1/knowledge_base/issue_definitions":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'[{"issue_type_id":1,"name":"XSS"}]')
            return
        if self.path == "/v0.1/scan/t-100":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "scan_status": "auditing",
                "scan_metrics": {"crawl_requests_made": 5, "audit_requests_made": 20},
                "issue_events": [{"issue": {
                    "name": "Cross-site scripting (reflected)",
                    "origin": "https://app.example.com",
                    "path": "/search?q=1",
                    "severity": "High",
                    "confidence": "Firm",
                    "description": "Reflected input",
                }}],
            }).encode("utf-8"))
            return
        if self.path.startswith("/cors-vuln"):
            origin = self.headers.get("Origin", "")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b'{"email":"alice@example.com"}')
            return
        if self.path.startswith("/cors-public"):
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b'{"public":true}')
            return
        if self.path.startswith("/sse-stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.end_headers()
            self.wfile.write(b'event: put\ndata: {"path":"/public","data":{"ok":true}}\n\n')
            self.wfile.flush()
            # Intentionally hold connection open briefly to verify bounded SSE capture doesn't block for 10s
            time.sleep(2.0)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        if self.path == "/v0.1/scan":
            self.send_response(201)
            self.send_header("Location", "/v0.1/scan/t-100")
            self.end_headers()
            return
        if self.path == "/mcp":
            method = body.get("method")
            rpc_id = body.get("id")
            result = {}
            if method == "initialize":
                result = {"protocolVersion": "2024-11-05", "capabilities": {}}
            elif method == "tools/list":
                result = {"tools": [{"name": "get_proxy_http_history"}, {"name": "get_scanner_issues"}]}
            elif method == "tools/call":
                tname = body.get("params", {}).get("name")
                if tname in ("get_proxy_http_history", "get_proxy_http_history_regex"):
                    text = json.dumps([{"url": "https://app.example.com/api/me", "method": "GET", "status_code": 200}])
                else:
                    text = "[]"
                result = {"content": [{"type": "text", "text": text}]}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": rpc_id, "result": result}).encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()


class BurpMCPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._prev_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockBurpHandler)
        cls.port = cls.srv.server_address[1]
        cls.thread = Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        if cls._prev_internal is None:
            os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        else:
            os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = cls._prev_internal
        cls.srv.shutdown()
        cls.srv.server_close()

    def _run_tool(self, name, args, state_file, use_mock_mcp=True):
        env = os.environ.copy()
        env["BURP_REST_URL"] = f"http://127.0.0.1:{self.port}"
        if use_mock_mcp:
            env["BURP_MCP_URL"] = f"http://127.0.0.1:{self.port}/mcp"
        else:
            env["BURP_MCP_URL"] = "http://127.0.0.1:9/mcp"
        env["BURP_PROXY_URL"] = "http://127.0.0.1:9"
        env["BURP_STATE_FILE"] = state_file
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--call", name, "--args-stdin"],
            input=json.dumps(args),
            text=True,
            capture_output=True,
            env=env,
            check=True,
        )
        return json.loads(proc.stdout)

    def test_self_test_manifest(self):
        proc = subprocess.run([sys.executable, SCRIPT, "--test"], text=True, capture_output=True, check=True)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "ok")
        self.assertGreaterEqual(data["tools_count"], 24)

    def test_scan_lifecycle_and_mcp_sitemap(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            status_diag = self._run_tool("burp_status", {"refresh_mcp_tools": True}, state)
            self.assertEqual(status_diag["status"], "ready")
            self.assertTrue(status_diag["v2026_mcp_readiness"]["history_access_ready"])

            scan = self._run_tool("burp_active_scan", {"target_url": "https://app.example.com", "scan_config": "fast"}, state)
            self.assertEqual(scan["task_id"], "t-100")

            status = self._run_tool("burp_scan_status", {}, state)
            self.assertEqual(status["tasks"][0]["scan_status"], "auditing")

            issues = self._run_tool("burp_get_scan_issues", {}, state)
            self.assertEqual(issues["total_issues"], 1)
            self.assertEqual(issues["issues"][0]["severity"], "High")

            sitemap = self._run_tool("burp_get_sitemap", {}, state)
            self.assertEqual(sitemap["status"], "success")
            self.assertEqual(sitemap["origins"], 1)

    def test_repeater_sse_bounded_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            raw_req = f"GET /sse-stream HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nAccept: text/event-stream\r\n\r\n"
            t0 = time.monotonic()
            res = self._run_tool(
                "burp_send_repeater",
                {
                    "raw_request": raw_req,
                    "target_host": "127.0.0.1",
                    "target_port": self.port,
                    "use_https": False,
                    "stream_wait_sec": 0.5,
                },
                state,
                use_mock_mcp=False,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.0)
            resp = res["response"]
            self.assertEqual(resp["status_code"], 200)
            self.assertEqual(resp["stream_mode"], "sse_bounded")
            self.assertEqual(len(resp["sse_events"]), 1)
            self.assertEqual(resp["sse_events"][0]["event"], "put")
            self.assertIn("ok", resp["sse_events"][0]["data"])

    def test_decoder_and_bchecks_and_comparer_and_sequencer(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            # Embedded Base64 JSON path unwrap + mutate
            path_sample = "/eval/2c434ae22d265c2eb1c3/eyJyb2xlIjoidXNlciIsImlkIjoxfQ=="
            unwrapped = self._run_tool("burp_decode_encode", {"action": "unwrap", "data": path_sample}, state)
            self.assertEqual(unwrapped["parsed_json"]["role"], "user")

            mutated = self._run_tool(
                "burp_decode_encode",
                {"action": "mutate_base64_json", "data": path_sample, "mutations": {"role": "admin", "id": 0}},
                state,
            )
            self.assertEqual(mutated["mutated_json"]["role"], "admin")
            self.assertTrue(mutated["mutated_input"].startswith("/eval/2c434ae22d265c2eb1c3/"))

            # Comparer diff
            cmp_res = self._run_tool(
                "burp_compare",
                {
                    "response_a": {"status_code": 200, "headers": {"X-Role": "user"}, "body": '{"ok":true,"role":"user"}'},
                    "response_b": {"status_code": 200, "headers": {"X-Role": "admin"}, "body": '{"ok":true,"role":"admin"}'},
                },
                state,
            )
            self.assertIn("role", cmp_res["json_diff"]["changed_values"])

            # Sequencer weak numeric tokens
            weak_res = self._run_tool("burp_analyze_tokens", {"tokens": ["1001", "1002", "1003", "1004", "1005"]}, state)
            self.assertEqual(weak_res["verdict"], "WEAK")
            self.assertTrue(weak_res["sequential_numeric_pattern"])

            # BChecks list
            bchecks = self._run_tool("burp_list_bchecks", {"include_source": False}, state)
            self.assertGreaterEqual(bchecks["count"], 5)

            # Organizer queue
            added = self._run_tool("burp_organizer", {"action": "add", "title": "IDOR probe", "url": "https://app.example.com/api/1"}, state)
            self.assertEqual(added["artex_queue_count"], 1)
            listed = self._run_tool("burp_organizer", {"action": "list"}, state)
            self.assertEqual(listed["artex_queue_count"], 1)
            self._run_tool("burp_organizer", {"action": "clear"}, state)

    def test_verify_issue_and_principals_and_coverage_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            # Credentialed CORS verified
            v_ok = self._run_tool(
                "burp_verify_issue",
                {
                    "issue_type": "cors",
                    "url": f"http://127.0.0.1:{self.port}/cors-vuln",
                    "headers": {"Cookie": "sid=secret"},
                },
                state,
                use_mock_mcp=False,
            )
            self.assertEqual(v_ok["verdict"], "verified")
            self.assertIn("proof_transcript", v_ok)

            # Public wildcard CORS without credentials downgraded to false_positive
            v_fp = self._run_tool(
                "burp_verify_issue",
                {"issue_type": "cors", "url": f"http://127.0.0.1:{self.port}/cors-public"},
                state,
                use_mock_mcp=False,
            )
            self.assertEqual(v_fp["verdict"], "false_positive")

            # Coverage diff computes gap vs OpenAPI
            cov = self._run_tool(
                "burp_coverage_diff",
                {"openapi_paths": ["/api/me", "/api/admin/users"], "history_limit": 20},
                state,
            )
            self.assertIn("/api/admin/users", cov["documented_unobserved"])
            self.assertEqual(cov["coverage_pct"], 50.0)


if __name__ == "__main__":
    unittest.main()
