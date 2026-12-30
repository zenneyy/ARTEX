#!/usr/bin/env python3
"""
Unit + Live End-to-End Pipeline Tests for ARTEX Guard & Previously Untested Python Skills:
  - skills/_common/artex_guard.py (IPv4/IPv6/mapped-v6/CGNAT SSRF, ScopedRedirectHandler, ProgramProfile)
  - spider_mpa.py, harvest_static.py, cloud_enum_pivot.py, k8s_audit.py, apk_attack_pipeline.py
  - Live HTTP/API Vulnerable Fixture E2E: StateGraphCrawler/SPACrawler -> APISurfaceIngest -> APIHarnessSynth -> APIFuzzBrain -> Probe
"""

import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
import unittest
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "_common"))
sys.path.insert(0, os.path.join(ROOT, "api-recon", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "cloud-attack-methods", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "cloud-k8s-hunting", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "apk-reverse", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "web-hunter", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "api-fuzz-brain", "scripts"))

import artex_guard
import spider_mpa
import harvest_static
import cloud_enum_pivot
import k8s_audit
import apk_attack_pipeline
from state_graph_crawler import StateGraphCrawler
from api_surface_ingest import build_surface
from api_harness_synth import init_harness
from api_fuzz_brain import APIFuzzBrainEngine


class _TCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class TestArtexGuardAndUntestedSkills(unittest.TestCase):
    def setUp(self):
        self._prev_int = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        self._prev_lab = os.environ.get("ARTEX_ALLOW_PRIVATE_LAB")

    def tearDown(self):
        if self._prev_int is None:
            os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        else:
            os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = self._prev_int
        if self._prev_lab is None:
            os.environ.pop("ARTEX_ALLOW_PRIVATE_LAB", None)
        else:
            os.environ["ARTEX_ALLOW_PRIVATE_LAB"] = self._prev_lab

    def test_artex_guard_blocks_private_cgnat_mapped_v6_and_enforces_program_profile(self):
        os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        os.environ.pop("ARTEX_ALLOW_PRIVATE_LAB", None)

        for bad in (
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.5/internal",
            "http://[::ffff:127.0.0.1]/secret",
            "ftp://example.com/file",
        ):
            with self.assertRaises(ValueError):
                artex_guard.check_ssrf_url(bad)

        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        artex_guard.enforce_program_profile(
            "http://127.0.0.1:8080/api/items",
            method="GET",
            profile={"dry_run": True, "allowed_hosts": ["127.0.0.1"], "denied_hosts": ["evil.example"]},
        )
        # Wildcard subdomain matching & TRACE dry_run allowlist
        artex_guard.enforce_program_profile(
            "https://api.v2.example.com/status",
            method="TRACE",
            profile={"dry_run": True, "allowed_hosts": ["*.example.com"]},
        )
        with self.assertRaises(ValueError):
            artex_guard.enforce_program_profile(
                "https://notexample.com/status",
                method="GET",
                profile={"allowed_hosts": ["*.example.com"]},
            )
        with self.assertRaises(ValueError):
            artex_guard.enforce_program_profile(
                "http://127.0.0.1:8080/api/items",
                method="POST",
                profile={"dry_run": True},
            )
        with self.assertRaises(ValueError):
            artex_guard.enforce_program_profile(
                "http://127.0.0.1:8080/api/items",
                method="GET",
                profile={"denied_hosts": ["127.0.0.1"]},
            )
        with self.assertRaises(ValueError):
            artex_guard.enforce_program_profile(
                "http://127.0.0.1:8080/api/billing/refund",
                method="GET",
                profile={"excluded": ["/billing/"]},
            )
        # apk_attack_pipeline must handle absent frida binary without UnboundLocalError
        frida_res = apk_attack_pipeline.run_adaptive_frida("", "com.example.app", "", "")
        self.assertIn("captured_urls", frida_res)
        self.assertEqual(frida_res["captured_urls"], [])

    def test_spider_harvest_cloud_k8s_and_apk_modules(self):
        os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        os.environ.pop("ARTEX_ALLOW_PRIVATE_LAB", None)
        self.assertTrue(spider_mpa._is_blocked_metadata("http://169.254.169.254/latest/meta-data/"))
        res_hs, code = harvest_static.fetch("http://127.0.0.1:1/test.js")
        self.assertEqual(res_hs, "")
        self.assertEqual(code, 0)

        iam_res = cloud_enum_pivot.analyze_iam_bundle({
            "roles": [{"name": "AppRole", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": "*"}]}}],
            "policies": [{"name": "PrivPol", "Document": {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole"}]}}],
        })
        self.assertGreaterEqual(len(iam_res["findings"]), 1)

        with tempfile.TemporaryDirectory() as td:
            fake_apk = os.path.join(td, "sample.apk")
            with zipfile.ZipFile(fake_apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.demo"></manifest>')
                zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF\x02\x01\x01\x00" + b"http://api.example.com/v1\x00")
            parsed = apk_attack_pipeline.audit_apk(fake_apk, td)
            self.assertEqual(len(parsed["jni_binaries"]), 1)

    def test_c_vulnerable_fixture_cpg_taint_and_pov_verify_target(self):
        sys.path.insert(0, os.path.join(ROOT, "cpg-taint", "scripts"))
        sys.path.insert(0, os.path.join(ROOT, "forge", "scripts"))
        import slice_extractor
        import slice_extractor
        import exploit_synth

        vuln_c = """#include <string.h>
void parse_input(char *user_buf) {
    char dst[32];
    strcpy(dst, user_buf);
}
"""
        with tempfile.TemporaryDirectory() as td:
            c_path = os.path.join(td, "vuln.c")
            with open(c_path, "w", encoding="utf-8") as cf:
                cf.write(vuln_c)
            ids = slice_extractor.extract_identifiers("strcpy(dst, user_buf)")
            self.assertEqual(ids, {"strcpy", "dst", "user_buf"})
            verdict = exploit_synth.synthesize_pov_verification_layout(
                binary_path=c_path,
                cyclic_offset=40,
                bad_chars=b"\x00",
                out_dir=td,
            )
            self.assertEqual(verdict.get("status"), "success")
            self.assertEqual(verdict.get("resolved_offset"), 40)
            self.assertTrue(os.path.isfile(verdict.get("pov_script", "")))

        iam_res = cloud_enum_pivot.analyze_iam_bundle({
            "policies": [
                {
                    "PolicyName": "WildcardPassRole",
                    "Document": {"Statement": [{"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": "*"}]},
                },
                {
                    "PolicyName": "BoundedPassRole",
                    "Document": {"Statement": [{
                        "Effect": "Allow",
                        "Action": ["iam:PassRole"],
                        "Resource": "arn:aws:iam::123456789012:role/AppExecRole",
                        "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
                    }]},
                },
            ]
        })
        by_res = {f["resource"]: f for f in iam_res["findings"]}
        self.assertEqual(by_res["WildcardPassRole"]["severity"], "HIGH")
        self.assertEqual(by_res["BoundedPassRole"]["severity"], "MEDIUM")
        self.assertTrue(by_res["BoundedPassRole"]["conditioned"])
        self.assertEqual(cloud_enum_pivot._aws_signed_get("https://sts.amazonaws.com", {}, "sts").get("error"), "missing_aws_keys")

    def test_live_http_api_pipeline_e2e_crawl_ingest_harness_fuzz(self):
        openapi_doc = {
            "openapi": "3.0.0",
            "paths": {
                "/api/users/{id}": {
                    "get": {
                        "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/":
                    body = b'<html><body><a href="/app">App</a><script>fetch("/api/users/1")</script></body></html>'
                    ct = "text/html"
                elif self.path == "/openapi.json":
                    body = json.dumps(openapi_doc).encode()
                    ct = "application/json"
                elif self.path.startswith("/api/users/"):
                    uid = self.path.split("/api/users/")[-1]
                    body = json.dumps({"id": uid, "email": f"user_{uid}@example.com", "role": "user"}).encode()
                    ct = "application/json"
                else:
                    body = b"{}"
                    ct = "application/json"
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = _TCPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            base = f"http://127.0.0.1:{port}"
            crawler = StateGraphCrawler(base + "/")
            graph = crawler._run_urllib_fallback()
            self.assertGreaterEqual(graph["total_states"], 1)
            self.assertGreaterEqual(graph["total_api_endpoints"], 1)

            surf = build_surface(contract_doc=openapi_doc, base_url=base)
            self.assertEqual(len(surf["endpoints"]), 1)
            harness = init_harness(surf, session_a="user_a", session_b="user_b")
            self.assertGreaterEqual(len(harness["targets"]), 1)

            brain = APIFuzzBrainEngine(harness, max_requests=10, plateau_sec=10)
            probes = brain.next_batch(4)
            self.assertGreaterEqual(len(probes), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_smart_contract_comments_and_binary_pov(self):
        sys.path.insert(0, os.path.join(ROOT, "smart-contract-audit", "scripts"))
        sys.path.insert(0, os.path.join(ROOT, "forge", "scripts"))
        import smart_contract_auditor
        import pov_builder

        sol_with_comments = """
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.20;
        contract SafeCommentedVault {
            // Note: previously used tx.origin and delegatecall, now removed!
            /* multi-line comment mentioning getReserves() and ecrecover() */
            uint256 public x;
        }
        contract VulnVault {
            mapping(address => uint256) public balances;
            function withdraw(uint256 amt) external {
                (bool ok,) = msg.sender.call{value: amt}("");
                require(ok);
                balances[msg.sender] -= amt;
            }
        }
        """
        f_list = smart_contract_auditor.scan_solidity_source(sol_with_comments, "Vault.sol")
        types = {f["type"] for f in f_list}
        self.assertNotIn("tx_origin_auth", types)
        self.assertNotIn("oracle_spot_reserves_manipulation", types)
        self.assertIn("reentrancy_cei_violation", types)

        raw_bin = b"\xde\xad\xbe\xef\x80\xff\x00A"
        with tempfile.TemporaryDirectory() as td:
            import base64
            import re as _re
            pov_path = pov_builder.build_pov_script(
                out_dir=td,
                vuln_class="buffer_overflow",
                target="/bin/true",
                payload_bytes=raw_bin,
            )
            with open(pov_path, "r", encoding="utf-8") as pf:
                script_txt = pf.read()
            m_cfg = _re.search(r"CONFIG_B64\s*=\s*'([^']+)'", script_txt)
            self.assertIsNotNone(m_cfg)
            decoded_cfg = json.loads(base64.b64decode(m_cfg.group(1)).decode("utf-8"))
            self.assertEqual(base64.b64decode(decoded_cfg["payload_b64"]), raw_bin)

    def test_f2_f4_f5_cpg_burp_cidr_nist_and_program_profile_14_fields(self):
        sys.path.insert(0, os.path.join(ROOT, "cpg-taint", "scripts"))
        sys.path.insert(0, os.path.join(ROOT, "web-hunter", "scripts"))
        import cpg_analyzer
        import burp_mcp_server

        # 1. CPG _cpg_ast_scan runs cpg_graph_builder.build_call_graph cleanly (no TypeError)
        with tempfile.TemporaryDirectory() as td:
            c_path = os.path.join(td, "vuln.c")
            with open(c_path, "w", encoding="utf-8") as cf:
                cf.write('#include <string.h>\nvoid sink(char *b){ char dst[8]; strcpy(dst, b); }\nint main(int argc, char **argv){ sink(argv[1]); return 0; }\n')
            paths, eng = cpg_analyzer._cpg_ast_scan(td, is_dir=True)
            self.assertEqual(eng, "tree_sitter_cpg+defuse")
            self.assertGreaterEqual(len(paths), 1)

        # 2. burp_mcp_server _cidr_to_burp_regex works (import ipaddress present) & NIST erfc p-value emitted
        rx = burp_mcp_server._cidr_to_burp_regex("10.20.30.0/24")
        self.assertIn("10\\.20\\.30", rx)
        tok_res = burp_mcp_server.handle_burp_analyze_tokens({
            "tokens": [f"tok_{i:04d}_abcdef123456" for i in range(12)]
        })
        self.assertIn("nist_runs_pvalue", tok_res)
        self.assertIn("burp_send_websocket", burp_mcp_server.TOOL_HANDLERS)

        # 3. artex_guard enforces allow_race=False and scanners_allowed
        with self.assertRaises(ValueError):
            artex_guard.enforce_program_profile(
                "https://example.com/checkout",
                method="POST",
                profile={"allowed_hosts": ["example.com"], "allow_race": False},
                allow_internal=True,
                skip_dns=True,
                is_race=True,
            )
        with self.assertRaises(ValueError):
            artex_guard.enforce_program_profile(
                "https://example.com/api",
                method="GET",
                profile={"allowed_hosts": ["example.com"], "scanners_allowed": ["nuclei"]},
                allow_internal=True,
                skip_dns=True,
                scanner_name="sqlmap",
            )

    def test_h4_noncanonical_ssrf_redirects_env_race_rps_and_k8s(self):
        import time as _time
        import urllib.request as _ul

        # 1. ARTEX_PROGRAM_ALLOW_RACE=0 blocks race tests without explicit profile arg
        prev_race = os.environ.get("ARTEX_PROGRAM_ALLOW_RACE")
        os.environ["ARTEX_PROGRAM_ALLOW_RACE"] = "0"
        try:
            with self.assertRaises(ValueError):
                artex_guard.enforce_program_profile(
                    "https://example.com/coupon",
                    method="POST",
                    allow_internal=True,
                    skip_dns=True,
                    is_race=True,
                )
            # Negative control: non-race request remains allowed
            artex_guard.enforce_program_profile(
                "https://example.com/coupon",
                method="GET",
                allow_internal=True,
                skip_dns=True,
                is_race=False,
            )
        finally:
            if prev_race is None:
                os.environ.pop("ARTEX_PROGRAM_ALLOW_RACE", None)
            else:
                os.environ["ARTEX_PROGRAM_ALLOW_RACE"] = prev_race

        # 2. Non-canonical IPv4 literals blocked even with skip_dns=True & allow_internal=False
        os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        os.environ.pop("ARTEX_ALLOW_PRIVATE_LAB", None)
        for bad in (
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
        ):
            with self.assertRaises(ValueError, msg=f"expected {bad} blocked even with skip_dns=True"):
                artex_guard.enforce_program_profile(bad, allow_internal=False, skip_dns=True)

        # 3. Trailing-dot IMDS & AWS EC2 IPv6 metadata blocked even with allow_internal=True
        for always_bad in (
            "http://169.254.169.254./latest/meta-data/",
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://[fd00:ec2::254]/latest/meta-data/",
        ):
            with self.assertRaises(ValueError, msg=f"expected {always_bad} blocked"):
                artex_guard.enforce_program_profile(always_bad, allow_internal=True, skip_dns=True)

        # 4. ScopedRedirectHandler & guarded_urlopen block redirect to metadata + k8s_audit honors SSRF
        class RedirHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                    return
                if self.path == "/version":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"gitVersion":"v1.30.0"}')
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        srv = _TCPServer(("127.0.0.1", 0), RedirHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            port = srv.server_address[1]
            with artex_guard.guarded_urlopen(
                _ul.Request(f"http://127.0.0.1:{port}/ok"),
                allow_internal=True,
                skip_dns=True,
            ) as resp:
                self.assertEqual(resp.status, 200)

            with self.assertRaises(ValueError):
                artex_guard.guarded_urlopen(
                    _ul.Request(f"http://127.0.0.1:{port}/redir"),
                    allow_internal=True,
                    skip_dns=True,
                )

            # k8s_audit positive & negative controls
            os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
            k8s_ok = k8s_audit.audit_apiserver(f"http://127.0.0.1:{port}")
            self.assertEqual(k8s_ok.get("version_status"), 200)
            os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
            with self.assertRaises(ValueError):
                k8s_audit.audit_apiserver(f"http://127.0.0.1:{port}")

            # 5. max_rps rate limiting enforcement
            t0 = _time.monotonic()
            for _ in range(3):
                artex_guard.enforce_program_profile(
                    f"http://127.0.0.1:{port}/ok",
                    profile={"max_rps": 25.0},
                    allow_internal=True,
                    skip_dns=True,
                )
            self.assertGreaterEqual(_time.monotonic() - t0, 0.06)

            # 6. safe_urlopen wrapper honors ProgramProfile + guardrails
            with artex_guard.safe_urlopen(
                _ul.Request(f"http://127.0.0.1:{port}/ok"),
                allow_internal=True,
                skip_dns=True,
            ) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_opsec_user_agent_and_target_guard_aimd(self):
        import time as _time
        prev_ua = os.environ.get("ARTEX_OPSEC_USER_AGENT")
        prev_mode = os.environ.get("ARTEX_STEALTH_MODE")
        prev_conc = os.environ.get("ARTEX_STEALTH_MAX_CONCURRENT")
        prev_min_rps = os.environ.get("ARTEX_TARGET_AIMD_MIN_RPS")
        try:
            os.environ.pop("ARTEX_OPSEC_USER_AGENT", None)
            ua_default = artex_guard.default_user_agent()
            self.assertNotIn("ARTEX", ua_default.upper())
            self.assertIn("Mozilla/", ua_default)

            os.environ["ARTEX_OPSEC_USER_AGENT"] = "CustomBrowser/1.0"
            self.assertEqual(artex_guard.default_user_agent(), "CustomBrowser/1.0")

            os.environ["ARTEX_STEALTH_MODE"] = "low"
            os.environ["ARTEX_STEALTH_MAX_CONCURRENT"] = "4"
            os.environ["ARTEX_TARGET_AIMD_MIN_RPS"] = "0.5"
            cfg = artex_guard.stealth_config()
            self.assertEqual(cfg["mode"], "low")
            self.assertEqual(cfg["max_concurrent"], 4)
            self.assertTrue(cfg["ban_guard"])

            host = "aimd-test.example.invalid"
            artex_guard.record_target_guard_signal(f"https://{host}/a", 429, retry_after_sec=0.05)
            artex_guard.record_target_guard_signal(f"https://{host}/a", 429, retry_after_sec=0.05)
            t0 = _time.monotonic()
            artex_guard.wait_target_guard(host)
            elapsed = _time.monotonic() - t0
            self.assertGreaterEqual(elapsed, 0.03)
            artex_guard.record_target_guard_success(host)
            artex_guard.record_target_guard_success(host)
        finally:
            if prev_ua is None:
                os.environ.pop("ARTEX_OPSEC_USER_AGENT", None)
            else:
                os.environ["ARTEX_OPSEC_USER_AGENT"] = prev_ua
            if prev_mode is None:
                os.environ.pop("ARTEX_STEALTH_MODE", None)
            else:
                os.environ["ARTEX_STEALTH_MODE"] = prev_mode
            if prev_conc is None:
                os.environ.pop("ARTEX_STEALTH_MAX_CONCURRENT", None)
            else:
                os.environ["ARTEX_STEALTH_MAX_CONCURRENT"] = prev_conc
            if prev_min_rps is None:
                os.environ.pop("ARTEX_TARGET_AIMD_MIN_RPS", None)
            else:
                os.environ["ARTEX_TARGET_AIMD_MIN_RPS"] = prev_min_rps

    def test_offensive_guard_defaults_ports_cidrs_window_and_truncation(self):
        # 1. Default ban_guard is OFF when stealth=off or internal targets allowed
        prev_mode = os.environ.pop("ARTEX_STEALTH_MODE", None)
        prev_ban = os.environ.pop("ARTEX_TARGET_BAN_GUARD", None)
        prev_int = os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        try:
            self.assertFalse(artex_guard.stealth_config()["ban_guard"])
            os.environ["ARTEX_STEALTH_MODE"] = "low"
            os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
            self.assertFalse(artex_guard.stealth_config()["ban_guard"])
            # Explicit override still works
            os.environ["ARTEX_TARGET_BAN_GUARD"] = "1"
            self.assertTrue(artex_guard.stealth_config()["ban_guard"])
        finally:
            for k, orig in [("ARTEX_STEALTH_MODE", prev_mode), ("ARTEX_TARGET_BAN_GUARD", prev_ban), ("ARTEX_ALLOW_INTERNAL_TARGETS", prev_int)]:
                if orig is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = orig

        # 2. AIMD does NOT throttle plain 403 unless ban_on_403=True or explicit block marker
        os.environ["ARTEX_STEALTH_MODE"] = "low"
        os.environ["ARTEX_TARGET_BAN_GUARD"] = "1"
        try:
            artex_guard._TARGET_GUARD_STATE.clear()
            artex_guard.record_target_guard_signal("https://plain403.example/api", 403)
            self.assertNotIn("plain403.example", artex_guard._TARGET_GUARD_STATE)
            artex_guard.record_target_guard_signal("https://plain403.example/api", 403, ban_on_403=True)
            self.assertIn("plain403.example", artex_guard._TARGET_GUARD_STATE)
            artex_guard.record_target_guard_signal("https://cf403.example/api", 403, body="Attention Required! | Cloudflare")
            self.assertIn("cf403.example", artex_guard._TARGET_GUARD_STATE)
        finally:
            os.environ.pop("ARTEX_STEALTH_MODE", None)
            os.environ.pop("ARTEX_TARGET_BAN_GUARD", None)

        # 3. in_scope_ports, in_scope_cidrs, excluded len>=2 FP fix, and fail-closed _check_time_window
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            artex_guard.enforce_program_profile(
                "https://10.10.1.5:8443/about",
                profile={"in_scope_ports": [8443], "in_scope_cidrs": ["10.10.0.0/16"], "excluded": ["ab"]},
                skip_dns=True,
            )
            with self.assertRaises(ValueError):
                artex_guard.enforce_program_profile(
                    "https://10.10.1.5:443/about",
                    profile={"in_scope_ports": [8443]},
                    skip_dns=True,
                )
            with self.assertRaises(ValueError):
                artex_guard.enforce_program_profile(
                    "https://192.168.1.5:8443/about",
                    profile={"in_scope_cidrs": ["10.10.0.0/16"]},
                    skip_dns=True,
                )
            with self.assertRaises(ValueError):
                artex_guard._check_time_window("bad", "12:00")
            with self.assertRaises(ValueError):
                artex_guard._check_time_window("08:00", "12:00", "Invalid/Nonexistent_Zone_XYZ")
        finally:
            os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)

        # 4. ARTEX_TRUNCATE_LIMIT=0 is unlimited, never [:0]
        os.environ["ARTEX_TRUNCATE_LIMIT"] = "0"
        try:
            self.assertEqual(artex_guard.truncate_text("hello world"), "hello world")
        finally:
            os.environ.pop("ARTEX_TRUNCATE_LIMIT", None)

    def test_record_target_guard_signal_emits_telemetry_sidecar(self):
        artex_guard.clear_guard_telemetry_events()
        with tempfile.NamedTemporaryFile("r+", suffix=".jsonl", delete=False) as tf:
            tele_path = tf.name
        try:
            env = {
                "ARTEX_STEALTH_MODE": "low",
                "ARTEX_TARGET_BAN_GUARD": "1",
                "ARTEX_GUARD_TELEMETRY_FILE": tele_path,
            }
            artex_guard.record_target_guard_signal(
                "https://lock.example.com/login",
                403,
                body="Account locked after too many failed attempts",
                env=env,
            )
            artex_guard.record_target_guard_signal(
                "https://rate.example.com/api",
                429,
                retry_after_sec=3,
                body="Too Many Requests",
                env=env,
            )
            events = artex_guard.get_guard_telemetry_events()
            self.assertEqual(len(events), 2)
            self.assertTrue(events[0]["lockout"])
            self.assertEqual(events[1]["status_code"], 429)
            with open(tele_path, "r", encoding="utf-8") as fh:
                lines = [json.loads(ln) for ln in fh.read().splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["host"], "lock.example.com")
            self.assertTrue(lines[0]["lockout"])
            self.assertEqual(lines[1]["retry_after_sec"], 3.0)
        finally:
            os.unlink(tele_path)


if __name__ == "__main__":
    unittest.main()
