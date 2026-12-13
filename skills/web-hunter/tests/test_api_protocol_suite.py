import base64
import hashlib
import json
import os
import sys
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import api_protocol_suite  # noqa: E402


class _ProtocolMockHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def handle_one_request(self):
        # Inspect raw HTTP request manually for WebSocket Upgrade vs normal HTTP
        self.raw_requestline = self.rfile.readline(65537)
        if not self.raw_requestline:
            self.close_connection = True
            return
        if not self.parse_request():
            return
        if self.headers.get("Upgrade", "").lower() == "websocket":
            cookie = self.headers.get("Cookie", "")
            if "sess=alice" not in cookie:
                self.send_response(401)
                self.end_headers()
                return
            ws_key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            self.wfile.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            self.wfile.flush()
            self.close_connection = True
            return
        mname = "do_" + self.command
        if hasattr(self, mname):
            getattr(self, mname)()

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if not auth:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"error":"unauthorized"}')
            return
        # Intentionally vulnerable endpoint accepting forged alg=none or HMAC token
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"user":"alice","admin_panel":true}')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if "__schema" in body:
            self.wfile.write(json.dumps({
                "data": {
                    "__schema": {
                        "queryType": {"name": "Query"},
                        "mutationType": {"name": "Mutation"},
                        "types": [{"name": "User", "kind": "OBJECT"}],
                    }
                }
            }).encode("utf-8"))
            return
        if "artexMissingField9912" in body:
            self.wfile.write(b'{"errors":[{"message":"Cannot query field. Did you mean users?"}]}')
            return
        if "a9:__typename" in body:
            data = {f"a{i}": "Query" for i in range(10)}
            self.wfile.write(json.dumps({"data": data}).encode("utf-8"))
            return
        self.wfile.write(b'{"data":{"__typename":"Query"}}')


class APIProtocolSuiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._prev_allow_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _ProtocolMockHandler)
        cls.port = cls.srv.server_address[1]
        cls.thread = Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        if cls._prev_allow_internal is None:
            os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        else:
            os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = cls._prev_allow_internal

    def test_jwt_weak_secret_crack_and_replay(self):
        tok = api_protocol_suite.sign_hs_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "101", "role": "user", "api_key": "exposed-key"},
            "supersecret",
        )
        res = api_protocol_suite.audit_jwt({
            "token": tok,
            "replay_url": f"http://127.0.0.1:{self.port}/api/me",
            "proxy_url": "",
        })
        self.assertEqual(res["cracked_hmac_secret"], "supersecret")
        types = {f["type"] for f in res["hygiene_findings"]}
        self.assertIn("weak_hmac_secret", types)
        self.assertIn("missing_exp", types)
        self.assertIn("sensitive_claims_in_jwt", types)
        self.assertGreaterEqual(len(res["confirmed_vulnerabilities"]), 1)

        # Negative control: strong uncrackable secret + future exp + no sensitive claims
        strong_tok = api_protocol_suite.sign_hs_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "202", "exp": 4102444800},
            "xK9!#z92Qp77Lm@2026!VeryStrong",
        )
        clean_res = api_protocol_suite.audit_jwt({"token": strong_tok, "proxy_url": ""})
        self.assertFalse(clean_res.get("cracked_hmac_secret"))
        clean_types = {f["type"] for f in clean_res.get("hygiene_findings", [])}
        self.assertNotIn("weak_hmac_secret", clean_types)
        self.assertEqual(clean_res.get("confirmed_vulnerabilities") or [], [])

    def test_graphql_introspection_suggestions_and_aliasing(self):
        res = api_protocol_suite.audit_graphql({
            "url": f"http://127.0.0.1:{self.port}/graphql",
            "proxy_url": "",
        })
        self.assertTrue(res["introspection_enabled"])
        self.assertTrue(res["field_suggestions_exposed"])
        self.assertTrue(res["alias_batching_allowed"])
        self.assertEqual(len(res["findings"]), 3)

    def test_websocket_cswsh_origin_bypass(self):
        res = api_protocol_suite.audit_websocket_cswsh({
            "url": f"ws://127.0.0.1:{self.port}/ws",
            "headers": {"Cookie": "sess=alice"},
            "proxy_url": "",
        })
        self.assertEqual(len(res["findings"]), 1)
        self.assertEqual(res["findings"][0]["type"], "cross_site_websocket_hijacking_cswsh")
        self.assertEqual(res["findings"][0]["severity"], "HIGH")

    def test_graphql_batch_and_ws_mutator_present(self):
        gql_res = api_protocol_suite.audit_graphql({
            "url": f"http://127.0.0.1:{self.port}/graphql",
            "proxy_url": "",
        })
        self.assertIn("array_batching_allowed", gql_res)
        self.assertIn("ws_subscription_upgraded", gql_res)
        self.assertIn("bola_field_exposed", gql_res)
        ws_res = api_protocol_suite.audit_websocket_cswsh({
            "url": f"ws://127.0.0.1:{self.port}/ws",
            "headers": {"Cookie": "sess=alice"},
            "proxy_url": "",
        })
        self.assertIn("fuzz_frame_results", ws_res)

    def test_soap_audit_executes_without_nameerror_and_respects_ssrf(self):
        res = api_protocol_suite.audit_soap({
            "url": f"http://127.0.0.1:{self.port}/soap",
            "soap_action": "GetProfile",
            "allow_private_lab": True,
            "proxy_url": "",
        })
        self.assertEqual(res.get("mode"), "soap")
        self.assertGreaterEqual(len(res.get("probes") or []), 3)
        self.assertTrue(any(f.get("type") == "soap_action_authorization_bypass" for f in res.get("findings") or []))
        prev = os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        try:
            with self.assertRaises(ValueError):
                api_protocol_suite.audit_soap({"url": "http://169.254.169.254/soap", "proxy_url": ""})
        finally:
            if prev is not None:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = prev

    def test_protocol_suite_ssrf_and_strict_dns_blocks(self):
        prev = os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        try:
            for bad_url in (
                "http://169.254.169.254/latest/meta-data/",
                "http://metadata.google.internal/computeMetadata/v1/",
                "http://127.0.0.1:8080/graphql",
                "ws://169.254.169.254/ws",
            ):
                with self.assertRaises(ValueError):
                    api_protocol_suite._check_ssrf_url(bad_url)
            with self.assertRaises(ValueError):
                api_protocol_suite._check_ssrf_url("https://nonexistent-artex-invalid.invalid/test", strict_dns=True)
        finally:
            if prev is not None:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = prev


if __name__ == "__main__":
    unittest.main()
