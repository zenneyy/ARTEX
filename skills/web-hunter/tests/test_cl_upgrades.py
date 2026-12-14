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


if __name__ == "__main__":
    unittest.main()
