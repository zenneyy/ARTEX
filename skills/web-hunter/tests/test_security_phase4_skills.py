import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILLS_ROOT = Path(__file__).resolve().parents[2]


def load_module(name, rel_path):
    spec = importlib.util.spec_from_file_location(name, str(SKILLS_ROOT / rel_path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPhase4SkillsSecurity(unittest.TestCase):
    def test_burp_coverage_diff_reads_sitemap_endpoints(self):
        burp_mod = load_module("burp_mcp_server", "web-hunter/scripts/burp_mcp_server.py")
        orig_hist = burp_mod.handle_burp_get_proxy_history
        orig_map = burp_mod.handle_burp_get_sitemap
        try:
            burp_mod.handle_burp_get_proxy_history = lambda _: {"transactions": []}
            burp_mod.handle_burp_get_sitemap = lambda _: {
                "status": "success",
                "sitemap": [
                    {"origin": "https://app.example.com", "endpoints": ["GET /api/users", "POST /api/orders"]}
                ],
            }
            res = burp_mod.handle_burp_coverage_diff({
                "openapi_paths": ["/api/users", "/api/orders", "/api/admin"],
            })
            self.assertEqual(res["observed_paths_count"], 2)
            self.assertEqual(res["documented_unobserved"], ["/api/admin"])
            self.assertIn("https://app.example.com/api/users", res["observed_urls"])
        finally:
            burp_mod.handle_burp_get_proxy_history = orig_hist
            burp_mod.handle_burp_get_sitemap = orig_map

    def test_race_engine_chunked_ipv6_and_ssrf(self):
        race_mod = load_module("race_engine", "web-hunter/scripts/race_engine.py")
        raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        parsed = race_mod.parse_http_response(raw)
        self.assertEqual(parsed["status_code"], 200)
        self.assertEqual(parsed["body"], "hello world")

        with self.assertRaises(ValueError):
            race_mod.RaceEngine("http://169.254.169.254/latest/meta-data/")._prepare_rfc7230_request()
        with self.assertRaises(ValueError):
            race_mod.RaceEngine("http://metadata.google.internal/")._prepare_rfc7230_request()
        with self.assertRaises(ValueError):
            race_mod.RaceEngine("https://[::1]:8443/transfer")._prepare_rfc7230_request()

        prev_env = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            host, port, use_ssl, _, _ = race_mod.RaceEngine("https://[::1]:8443/transfer")._prepare_rfc7230_request()
            self.assertEqual(host, "::1")
            self.assertEqual(port, 8443)
            self.assertTrue(use_ssl)
            with self.assertRaises(ValueError):
                race_mod.RaceEngine("http://169.254.169.254/latest/meta-data/")._prepare_rfc7230_request()
        finally:
            if prev_env is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = prev_env

    def test_headless_debugger_rejects_gdb_newline_injection(self):
        dbg = load_module("headless_debugger", "debugger/scripts/headless_debugger.py")
        with self.assertRaises(ValueError):
            dbg.run_headless_gdb("/bin/true", extra_args="arg\nshell id")

    def test_patch_synthesizer_checks_small_fixed_arrays(self):
        ps = load_module("patch_synthesizer", "remediation/scripts/patch_synthesizer.py")
        src = [
            "int foo(const char *src, size_t n) {\n",
            "    char buf[4];\n",
            "    memcpy(buf, src, n);\n",
            "    return 0;\n",
            "}\n",
        ]
        patched = "".join(ps.synthesize_patch_lines(src, 3, "stack-buffer-overflow"))
        self.assertIn("(size_t)(4)", patched)
        self.assertNotIn("sizeof(buf) > sizeof(void*)", patched)

    def test_vfs_patch_engine_blocks_path_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            diff_file = os.path.join(td, "evil.patch")
            with open(diff_file, "w", encoding="utf-8") as f:
                f.write("--- a/../../../outside.txt\n+++ b/../../../outside.txt\n@@ -1,1 +1,1 @@\n-old\n+new\n")
            proc = subprocess.run(
                [sys.executable, str(SKILLS_ROOT / "remediation/scripts/vfs_patch_engine.py"),
                 "--diff-file", diff_file, "--target-dir", td, "--validate"],
                capture_output=True, text=True
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("traversal", proc.stdout.lower() + proc.stderr.lower())

    def test_audit_reporter_honest_unverified_receipts(self):
        ar = load_module("audit_reporter", "reporting/scripts/audit_reporter.py")
        with tempfile.TemporaryDirectory() as td:
            ar.assemble_audit_package(
                [{"id": "ARTEX-1", "name": "Unpatched Bug", "class": "SQLI", "severity": "high"}],
                "", td, {"target_name": "app", "task_id": "T-1"}
            )
            receipt_path = os.path.join(td, "receipts", "ARTEX-1_receipt.json")
            with open(receipt_path, "r", encoding="utf-8") as f:
                receipt = json.load(f)
            self.assertFalse(receipt["benign_pass"])
            self.assertFalse(receipt["exploit_neutralized"])
            self.assertFalse(receipt["patch_synthesized"])

    def test_spider_mpa_rejects_lookalike_origin_prefix(self):
        spider = load_module("spider_mpa", "api-recon/scripts/spider_mpa.py")
        base_key = spider._origin_key("https://target.com/app")
        self.assertTrue(spider._same_origin("https://target.com/admin", base_key))
        self.assertFalse(spider._same_origin("https://target.com.evil.com/admin", base_key))
        self.assertFalse(spider._same_origin("http://target.com/admin", base_key))

    def test_pov_builder_blocks_eval_injection_and_defines_local_response(self):
        pb = load_module("pov_builder", "forge/scripts/pov_builder.py")
        with self.assertRaises(ValueError):
            pb.validate_safe_check_expr("__import__('os').system('id')")
        with tempfile.TemporaryDirectory() as td:
            path = pb.build_pov_script(td, "XSS", 'x"\nimport os', 0, 'p"""\nos.system("id")', "len(response) > 0")
            with open(path, "r", encoding="utf-8") as f:
                src = f.read()
            self.assertIn("CONFIG_B64", src)
            self.assertIn("response = response_bytes.decode", src)
            self.assertNotIn('os.system("id")', src)

    def test_auth_matrix_quotes_curl_reproduction(self):
        import http.server
        import socketserver
        import threading

        am = load_module("auth_matrix", "web-hunter/scripts/auth_matrix.py")
        quoted = am.shlex.quote("https://example.com/q?a=1'$(id)")
        self.assertTrue(quoted.startswith("'") and "$(id)" in quoted)

        class _AuthHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                if self.path == "/api/orders/1":
                    # Genuine BOLA/IDOR leak
                    body = b'{"order_id":"ord-9991","secret_token":"alice-secret-val"}'
                elif self.path == "/api/softreject":
                    # Attacker receives soft-200 error page (negative control)
                    if "owner" in auth:
                        body = b'{"profile":"alice","secret_token":"alice-secret-val"}'
                    else:
                        body = b'{"ok":false,"error":"unauthorized access denied"}'
                elif self.path == "/api/emptycollection":
                    # Attacker receives empty collection vs populated owner (negative control)
                    if "owner" in auth:
                        body = b'{"items":[{"id":1,"secret_token":"alice-secret-val"}]}'
                    else:
                        body = b'{"items":[]}'
                else:
                    body = b'{}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        srv = _Srv(("127.0.0.1", 0), _AuthHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        prev = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            eng = am.AuthMatrixEngine(
                endpoints=[f"{base}/api/orders/1", f"{base}/api/softreject", f"{base}/api/emptycollection"],
                roles_config={
                    "roles": {
                        "user_a": {"headers": {"Authorization": "Bearer owner"}, "resources": {"secret_token": "alice-secret-val"}},
                        "user_b": {"headers": {"Authorization": "Bearer attacker"}},
                    }
                },
            )
            report = eng.run()
            finding_eps = [f.get("endpoint", "") for f in report.get("findings", [])]
            self.assertTrue(any("/api/orders/1" in ep for ep in finding_eps), f"expected BOLA on /api/orders/1, got {report}")
            self.assertFalse(any("/api/softreject" in ep for ep in finding_eps), f"soft-200 FP triggered: {report}")
            self.assertFalse(any("/api/emptycollection" in ep for ep in finding_eps), f"empty-collection FP triggered: {report}")
        finally:
            srv.shutdown()
            srv.server_close()
            if prev is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = prev

    def test_h4_burp_verify_race_429_intruder_and_crawler_ssrf(self):
        import http.server
        import socketserver
        import threading

        burp_mod = load_module("burp_mcp_server", "web-hunter/scripts/burp_mcp_server.py")
        race_mod = load_module("race_engine", "web-hunter/scripts/race_engine.py")
        intruder_mod = load_module("intruder_engine", "web-hunter/scripts/intruder_engine.py")
        state_mod = load_module("state_graph_crawler", "web-hunter/scripts/state_graph_crawler.py")

        class _VulnAndCleanHandler(http.server.BaseHTTPRequestHandler):
            _race_cnt = 0

            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.startswith("/static_49"):
                    # Contains literal "49" without evaluating dynamic SSTI nonce (negative control)
                    body = b"<div>version 49 release notes</div>"
                    ct = "text/html"
                elif self.path.startswith("/json_xss"):
                    # Reflects <script> inside application/json (negative control for XSS)
                    body = json.dumps({"q": self.path}).encode("utf-8")
                    ct = "application/json"
                elif self.path.startswith("/intruder"):
                    body = b"<html><body>item=baseline</body></html>"
                    ct = "text/html"
                else:
                    body = b"<html><body>ok</body></html>"
                    ct = "text/html"
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                if self.path.startswith("/race_rate_limited"):
                    _VulnAndCleanHandler._race_cnt += 1
                    if _VulnAndCleanHandler._race_cnt == 1:
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b'{"redeemed":1}')
                    else:
                        self.send_response(429)
                        self.end_headers()
                        self.wfile.write(b'{"error":"rate limit"}')
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        srv = _Srv(("127.0.0.1", 0), _VulnAndCleanHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        prev = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        prev_prof = os.environ.get("ARTEX_PROGRAM_PROFILE_JSON")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            ssti_fp = burp_mod.handle_burp_verify_issue({"issue_type": "ssti", "url": f"{base}/static_49?q=x", "param": "q"})
            self.assertNotEqual(ssti_fp.get("verdict"), "verified", f"static 49 must not verify SSTI: {ssti_fp}")

            xss_json = burp_mod.handle_burp_verify_issue({"issue_type": "xss", "url": f"{base}/json_xss?q=x", "param": "q"})
            self.assertNotEqual(xss_json.get("verdict"), "verified", f"application/json reflection must not verify XSS: {xss_json}")

            # Race engine: 429/503 must not count as mutual exclusion signal (has_partial_exclusion=False)
            race_res = race_mod.RaceEngine(f"{base}/race_rate_limited", method="POST", concurrency=2, expected_success=1).run()
            self.assertFalse(race_res["summary"]["is_vulnerable"], f"429 rate-limit triggered race FP: {race_res}")

            # Intruder: dry_run blocks POST; GET succeeds with structural_sig
            os.environ["ARTEX_PROGRAM_DRY_RUN"] = "1"
            try:
                with self.assertRaises(ValueError):
                    intruder_mod.run_intruder_attack({
                        "raw_request": "POST /intruder HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nq=§a§",
                        "target_host": "127.0.0.1",
                        "target_port": srv.server_address[1],
                        "payload_sets": [["test1"]],
                        "allow_private_lab": True,
                        "proxy_url": "",
                    })
            finally:
                os.environ.pop("ARTEX_PROGRAM_DRY_RUN", None)

            ok_intr = intruder_mod.run_intruder_attack({
                "raw_request": "GET /intruder?q=§a§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                "target_host": "127.0.0.1",
                "target_port": srv.server_address[1],
                "payload_sets": [["alpha"]],
                "allow_private_lab": True,
                "proxy_url": "",
            })
            self.assertEqual(ok_intr.get("total_requests_sent"), 1)
            self.assertGreaterEqual(len(ok_intr.get("structural_clusters") or []), 1)
            self.assertTrue(all("structural_sig" in r for r in (ok_intr.get("interesting_results") or [])))

            # Crawler SSRF rejection when allow_internal unset (both _run_urllib_fallback & run)
            os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            blocked_fallback = state_mod.StateGraphCrawler(f"{base}/")._run_urllib_fallback()
            self.assertEqual(blocked_fallback.get("total_states"), 0)
            self.assertIn("SSRF Guard", str(blocked_fallback))
            if getattr(state_mod, "HAS_PLAYWRIGHT", False):
                with self.assertRaises(ValueError):
                    state_mod.StateGraphCrawler(f"{base}/").run()
            else:
                run_blocked = state_mod.StateGraphCrawler(f"{base}/").run()
                self.assertEqual(run_blocked.get("total_states"), 0)
                self.assertIn("SSRF Guard", str(run_blocked))
        finally:
            srv.shutdown()
            srv.server_close()
            if prev is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = prev
            if prev_prof is not None:
                os.environ["ARTEX_PROGRAM_PROFILE_JSON"] = prev_prof

    def test_harness_compiler_loop_scalar_width_and_extern_c(self):
        sys.path.insert(0, str(SKILLS_ROOT / "build-engine/scripts"))
        try:
            hc = load_module("harness_compiler_loop", "build-engine/scripts/harness_compiler_loop.py")
            with tempfile.TemporaryDirectory() as td:
                loop = hc.HarnessCompilerLoop(
                    td, "parse_hdr",
                    {"is_cpp": True, "parameters": [{"role": "SCALAR_NUMERIC", "name": "len64", "type": "uint64_t"}]},
                    td, is_cpp=True,
                )
                code = loop._generate_harness_source()
                self.assertIn("sizeof(uint64_t)", code)
                self.assertIn('extern "C"', code)
        finally:
            sys.path.pop(0)

    def test_fuzz_daemon_persists_state_across_restart(self):
        fd_mod = load_module("fuzz_daemon", "fuzz-brain/scripts/fuzz_daemon.py")
        with tempfile.TemporaryDirectory() as td:
            os.environ["ARTEX_FUZZ_STATE_DIR"] = td
            try:
                sess = fd_mod.FuzzSession("s_persist_1", "/bin/true", td, artifact_dir=td)
                fd_mod.register_session(sess)
                fd_mod._sessions.clear()
                restored = fd_mod.get_persisted_status("s_persist_1")
                self.assertIsNotNone(restored)
                self.assertEqual(restored["session_id"], "s_persist_1")
            finally:
                os.environ.pop("ARTEX_FUZZ_STATE_DIR", None)

    def test_playwright_bridge_nav_and_state_confinement(self):
        with open(SKILLS_ROOT / "web-hunter/scripts/playwright_session_bridge.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("def _is_blocked_ip", src)
        self.assertIn("def _confine_state_path", src)
        self.assertIn("_shared_check_ssrf_url", src)
        with open(SKILLS_ROOT / "_common/artex_guard.py", "r", encoding="utf-8") as gf:
            self.assertIn("DNS resolution failed", gf.read())

    def test_auth_matrix_backslash_substitution_and_admin_route_promotion(self):
        import http.server
        import socketserver
        import threading

        am = load_module("auth_matrix", "web-hunter/scripts/auth_matrix.py")
        sub_u, sub_b = am.substitute_template("https://example.com/u/:id", '{"k":":id"}', {"id": r"a\1b"})
        self.assertEqual(sub_u, r"https://example.com/u/a\1b")
        self.assertIn(r"a\1b", sub_b)

        class _AdminHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                if "admin_tok" in auth:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"users":["alice","bob"],"admin":true}')
                    return
                if "user_tok" in auth and self.headers.get("X-Original-URL") == "/admin/users":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"users":["alice","bob"],"admin":true}')
                    return
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"forbidden")

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        srv = _Srv(("127.0.0.1", 0), _AdminHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        prev = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            eng = am.AuthMatrixEngine(
                endpoints=[f"{base}/admin/users"],
                roles_config={
                    "roles": {
                        "user_a": {"headers": {"Authorization": "Bearer user_tok"}, "tier": 1},
                        "admin": {"headers": {"Authorization": "Bearer admin_tok"}, "tier": 3},
                    }
                },
            )
            rep = eng.run()
            self.assertEqual(rep["matrix"][0]["owner_role"], "admin")
            self.assertEqual(rep["matrix"][0]["role_evaluations"]["user_a"]["access_state"], "VULNERABLE_AUTH_BYPASS_DIFFERENTIAL")
        finally:
            srv.shutdown()
            srv.server_close()
            if prev is None:
                os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            else:
                os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = prev


if __name__ == "__main__":
    unittest.main()
