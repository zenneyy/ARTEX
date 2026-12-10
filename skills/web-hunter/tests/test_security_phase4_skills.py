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
        am = load_module("auth_matrix", "web-hunter/scripts/auth_matrix.py")
        quoted = am.shlex.quote("https://example.com/q?a=1'$(id)")
        self.assertTrue(quoted.startswith("'") and "$(id)" in quoted)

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
        self.assertIn("DNS resolution failed", src)


if __name__ == "__main__":
    unittest.main()
