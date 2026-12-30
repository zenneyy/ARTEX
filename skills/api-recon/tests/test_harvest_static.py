import http.server
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

_SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import harvest_static  # noqa: E402


class TestHarvestStatic(unittest.TestCase):
    def test_extract_endpoints_retains_high_value_single_segment_routes(self):
        js = """
        const a = "/graphql";
        const b = "/login";
        const c = "/upload";
        const d = "/token";
        const e = "/oauth";
        const f = "/metrics";
        const g = "/api/v1/users";
        const h = "/some/other/page";
        const noise = "/x";
        const asset = "/logo.png";
        """
        api, other = harvest_static.extract_endpoints(js)
        for want in ("/graphql", "/login", "/upload", "/token", "/oauth", "/metrics", "/api/v1/users"):
            self.assertIn(want, api, f"expected {want} in api endpoints: {api}")
        self.assertIn("/some/other/page", other)
        self.assertNotIn("/x", api)
        self.assertNotIn("/x", other)
        self.assertNotIn("/logo.png", api)
        self.assertNotIn("/logo.png", other)

    def test_chunk_urls_parses_nextjs_nuxt_and_es_import(self):
        base = "https://app.example.com/"
        js = """
        r.p="/_next/";
        var u = ({0:"app",1:"login"}[e]||e)+"."+{0:"aa11bb22",1:"cc33dd44"}[e]+".js";
        var m = "/_next/static/build123/_buildManifest.js";
        var c = "static/chunks/pages/admin-99887766.js";
        var n = "/_nuxt/entry.1234abcd.js";
        const lazy = () => import("./chunks/lazy-panel.mjs");
        """
        urls = harvest_static.chunk_urls(
            base,
            js,
            source_url="https://app.example.com/_next/static/runtime.js",
        )
        self.assertIn("https://app.example.com/_next/app.aa11bb22.js", urls)
        self.assertIn("https://app.example.com/_next/login.cc33dd44.js", urls)
        self.assertIn("https://app.example.com/_next/static/build123/_buildManifest.js", urls)
        self.assertIn("https://app.example.com/_next/static/chunks/pages/admin-99887766.js", urls)
        self.assertIn("https://app.example.com/_nuxt/entry.1234abcd.js", urls)
        self.assertIn("https://app.example.com/_next/static/chunks/lazy-panel.mjs", urls)

    def test_resolve_max_rounds_default_32_and_overrides(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ARTEX_HARVEST_MAX_ROUNDS", None)
            self.assertEqual(harvest_static._resolve_max_rounds(None), 32)
            os.environ["ARTEX_HARVEST_MAX_ROUNDS"] = "48"
            self.assertEqual(harvest_static._resolve_max_rounds(None), 48)
            self.assertEqual(harvest_static._resolve_max_rounds(12), 12)

    def test_main_expands_more_than_6_manifest_rounds(self):
        # Build a 9-deep chain of ES dynamic import() chunks (previously capped at 6 rounds)
        files = {
            "/": b'<html><script src="/_nuxt/r0.js"></script></html>',
        }
        for i in range(9):
            nxt = f'import("./r{i + 1}.js");' if i < 8 else 'const ep = "/metrics"; const g = "/graphql";'
            files[f"/_nuxt/r{i}.js"] = nxt.encode("utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = files.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                old_argv = sys.argv
                try:
                    with mock.patch.dict(os.environ, {"ARTEX_ALLOW_INTERNAL_TARGETS": "1"}):
                        sys.argv = [
                            "harvest_static.py",
                            f"http://127.0.0.1:{srv.server_port}/",
                            tmpdir,
                        ]
                        harvest_static.main()
                finally:
                    sys.argv = old_argv
                with open(os.path.join(tmpdir, "api_static.txt"), encoding="utf-8") as fh:
                    apis = fh.read().splitlines()
                self.assertIn("/metrics", apis)
                self.assertIn("/graphql", apis)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
