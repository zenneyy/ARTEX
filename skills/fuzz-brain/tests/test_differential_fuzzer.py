import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import differential_fuzzer as df  # noqa: E402


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class TestDifferentialFuzzerPlan2B(unittest.TestCase):
    def test_extract_focus_functions_and_patch_tokens_from_diff(self):
        diff = """diff --git a/src/parser.c b/src/parser.c
--- a/src/parser.c
+++ b/src/parser.c
@@ -42,4 +42,5 @@ int parse_packet(const char *buf, size_t n) {
     if (memcmp(buf, "MAGIC_HDR", 9) == 0) {
+        if (n > 0x400) return -1;
         memcpy(dst, buf, n);
     }
"""
        funcs = df.extract_focus_functions_from_diff(diff)
        self.assertIn("parse_packet", funcs)
        tokens = df.extract_patch_tokens_from_diff(diff, funcs)
        self.assertIn(b"MAGIC_HDR", tokens)
        self.assertIn(b"0x400", tokens)
        self.assertIn(b"parse_packet", tokens)

        lf_args = df.build_libfuzzer_focus_args(funcs, "/tmp/sync_c", max_runs=80, timeout_sec=2.0)
        self.assertTrue(any(a.startswith("-focus_function=parse_packet") for a in lf_args))
        self.assertIn("-runs=80", lf_args)
        self.assertIn("/tmp/sync_c", lf_args)

    def test_corpus_sync_deduplicates_and_copies_new_seeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            src1 = os.path.join(tmp, "src1")
            dst = os.path.join(tmp, "dst")
            os.makedirs(src1)
            with open(os.path.join(src1, "a"), "wb") as f:
                f.write(b"SEED_ONE")
            with open(os.path.join(src1, "b"), "wb") as f:
                f.write(b"SEED_ONE")  # duplicate content
            with open(os.path.join(src1, "c"), "wb") as f:
                f.write(b"SEED_TWO")
            n = df.sync_corpus_dirs([src1], dst)
            self.assertEqual(n, 2)
            self.assertEqual(len(os.listdir(dst)), 2)

    def test_diff_file_and_corpus_sync_with_target_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            diff_path = os.path.join(tmp, "fix.diff")
            with open(diff_path, "w", encoding="utf-8") as f:
                f.write(
                    "--- a/p.c\n+++ b/p.c\n@@ -1,2 +1,3 @@ int target_fn(char *s) {\n"
                    '+  if (strstr(s, "TOK_Z")) return 0;\n'
                )
            unpatched = os.path.join(tmp, "u.py")
            patched = os.path.join(tmp, "p.py")
            with open(unpatched, "w", encoding="utf-8") as f:
                f.write("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
            with open(patched, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env python3\nimport sys\n"
                    "data = sys.stdin.buffer.read()\n"
                    "if b'TOK_Z' in data: sys.exit(2)\n"
                    "sys.exit(0)\n"
                )
            os.chmod(unpatched, 0o755)
            os.chmod(patched, 0o755)

            sync_dir = os.path.join(tmp, "shared_corpus")
            out_dir = os.path.join(tmp, "out")
            rep = df.run_differential_fuzz(
                unpatched=unpatched,
                patched=patched,
                seeds=[b"TOK_Z_seed"],
                max_inputs=10,
                out_dir=out_dir,
                mode="stdin",
                diff_file=diff_path,
                sync_corpus_dir=sync_dir,
            )
            self.assertEqual(rep["focus_functions"], ["target_fn"])
            self.assertGreaterEqual(rep["patch_tokens_count"], 1)
            self.assertTrue(rep["regression_detected"])
            self.assertGreaterEqual(rep["corpus_synced_count"], 1)
            self.assertTrue(os.listdir(sync_dir))

    def test_openapi_and_json_structured_http_differential_probing(self):
        class UnpatchedHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0") or 0)
                _ = self.rfile.read(ln)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *args):
                pass

        class PatchedHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(ln)
                try:
                    obj = json.loads(body.decode("utf-8"))
                except Exception:
                    obj = {}
                # Regression on patched server when mass-assignment or non-string/null mutation arrives
                if isinstance(obj, dict) and ("role" in obj or obj.get("name") is None or isinstance(obj.get("name"), int)):
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b"NullPointerException")
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *args):
                pass

        u_srv = _ThreadingHTTPServer(("127.0.0.1", 0), UnpatchedHandler)
        p_srv = _ThreadingHTTPServer(("127.0.0.1", 0), PatchedHandler)
        threading.Thread(target=u_srv.serve_forever, daemon=True).start()
        threading.Thread(target=p_srv.serve_forever, daemon=True).start()

        prev_lab = os.environ.get("ARTEX_ALLOW_PRIVATE_LAB")
        os.environ["ARTEX_ALLOW_PRIVATE_LAB"] = "1"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                spec_path = os.path.join(tmp, "openapi.json")
                with open(spec_path, "w", encoding="utf-8") as f:
                    json.dump({
                        "openapi": "3.0.0",
                        "paths": {
                            "/api/users": {
                                "post": {
                                    "requestBody": {
                                        "content": {
                                            "application/json": {
                                                "schema": {"$ref": "#/components/schemas/UserCreate"}
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "components": {
                            "schemas": {
                                "UserCreate": {
                                    "type": "object",
                                    "properties": {
                                        "name": {"type": "string", "example": "alice"},
                                        "age": {"type": "integer", "example": 30},
                                    },
                                }
                            }
                        },
                    }, f)

                specs = df.load_openapi_probe_specs(spec_path)
                self.assertEqual(len(specs), 1)
                self.assertEqual(specs[0]["path"], "/api/users")
                self.assertEqual(specs[0]["body"], {"name": "alice", "age": 30})

                rep = df.run_differential_fuzz(
                    unpatched="",
                    patched="",
                    seeds=[],
                    max_inputs=25,
                    out_dir=os.path.join(tmp, "http_out"),
                    mode="http",
                    unpatched_url=f"http://127.0.0.1:{u_srv.server_port}",
                    patched_url=f"http://127.0.0.1:{p_srv.server_port}",
                    openapi_spec=spec_path,
                )
                self.assertGreater(rep["structured_http_probes"], 0)
                self.assertTrue(rep["regression_detected"], f"expected HTTP JSON regression, got {rep}")
                self.assertGreater(rep["divergence_count"], 0)
        finally:
            if prev_lab is None:
                os.environ.pop("ARTEX_ALLOW_PRIVATE_LAB", None)
            else:
                os.environ["ARTEX_ALLOW_PRIVATE_LAB"] = prev_lab
            u_srv.shutdown()
            p_srv.shutdown()
            u_srv.server_close()
            p_srv.server_close()


if __name__ == "__main__":
    unittest.main()
