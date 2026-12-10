import json
import os
import sys
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import intruder_engine  # noqa: E402


class _MockTargetHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if "/item/admin" in self.path:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"item":"secret-admin-record","secret":"flag{ok}"}')
            return
        if self.path.startswith("/item/"):
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"denied"}')
            return
        self.send_response(404)
        self.end_headers()


class IntruderEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._prev_allow_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        cls.srv = HTTPServer(("127.0.0.1", 0), _MockTargetHandler)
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

    def test_vector_modes_generation(self):
        tmpl = "GET /api?a=§1§&b=§x§ HTTP/1.1\r\nHost: example.com\r\n\r\n"
        _, sniper = intruder_engine.generate_attack_vectors(tmpl, "sniper", [["2", "3"]])
        self.assertEqual(len(sniper), 4)
        self.assertEqual(sniper[0]["payloads"], {"0": "2"})
        self.assertIn("b=x", sniper[0]["rendered"])

        _, bram = intruder_engine.generate_attack_vectors(tmpl, "battering_ram", [["ALL"]])
        self.assertEqual(len(bram), 1)
        self.assertIn("a=ALL&b=ALL", bram[0]["rendered"])

        _, pitch = intruder_engine.generate_attack_vectors(tmpl, "pitchfork", [["u1", "u2"], ["p1", "p2"]])
        self.assertEqual(len(pitch), 2)
        self.assertIn("a=u2&b=p2", pitch[1]["rendered"])

        _, cb = intruder_engine.generate_attack_vectors(tmpl, "cluster_bomb", [["u1", "u2"], ["p1", "p2"]])
        self.assertEqual(len(cb), 4)

    def test_live_intruder_anomaly_clustering(self):
        report = intruder_engine.run_intruder_attack({
            "raw_request": f"GET /item/§guest§ HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n\r\n",
            "target_host": "127.0.0.1",
            "target_port": self.port,
            "use_https": False,
            "attack_mode": "sniper",
            "payload_sets": [["user1", "user2", "admin"]],
            "proxy_url": "",
            "workers": 2,
        })
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["baseline"]["status_code"], 403)
        self.assertGreaterEqual(report["interesting_count"], 1)
        top = report["interesting_results"][0]
        self.assertEqual(top["status_code"], 200)
        self.assertEqual(top["payloads"], {"0": "admin"})

    def test_intruder_ssrf_and_redirect_guard(self):
        prev = os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        try:
            with self.assertRaises(ValueError):
                intruder_engine._check_ssrf_url("http://169.254.169.254/latest/meta-data/")
            with self.assertRaises(ValueError):
                intruder_engine._check_ssrf_url("http://127.0.0.1:8080/admin")
            redir = intruder_engine._ScopedRedirectHandler(allow_private_lab=False)
            with self.assertRaises(ValueError):
                redir.redirect_request(None, None, 302, "Found", {}, "http://169.254.169.254/latest/")
        finally:
            if prev is not None:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = prev


if __name__ == "__main__":
    unittest.main()
