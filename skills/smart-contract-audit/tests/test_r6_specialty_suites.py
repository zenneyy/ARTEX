#!/usr/bin/env python3
import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "active-directory-attack", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "java-middleware-hunting", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "business-fraud-testing", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "ai-llm-app-attack", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "smart-contract-audit", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "payment-security", "scripts"))

import ad_ingest_pivot
import middleware_probe
import business_invariant_fuzzer
import llm_app_auditor
import smart_contract_auditor
import payment_security_auditor


class _TCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class TestR6SpecialtySuites(unittest.TestCase):
    def setUp(self):
        self._prev_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS")
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"

    def tearDown(self):
        if self._prev_internal is None:
            os.environ.pop("ARTEX_ALLOW_INTERNAL_TARGETS", None)
        else:
            os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = self._prev_internal

    def test_smart_contract_auditor_detects_cei_txorigin_oracle_eip712(self):
        sol = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract VulnBank {
    mapping(address => uint256) public balances;
    function authCheck() public view returns (bool) {
        return tx.origin == msg.sender;
    }
    function withdraw(uint256 amt) public {
        require(balances[msg.sender] >= amt);
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] -= amt;
    }
    function price() public view returns (uint256) {
        return IPair(address(0)).getReserves();
    }
    function verifySig(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "VulnBank.sol"), "w", encoding="utf-8") as f:
                f.write(sol)
            res = smart_contract_auditor.audit_contracts({"project_dir": td})
            ftypes = {f["type"] for f in res["findings"]}
            self.assertIn("reentrancy_cei_violation", ftypes)
            self.assertIn("tx_origin_auth", ftypes)
            self.assertIn("oracle_spot_reserves_manipulation", ftypes)
            self.assertIn("signature_replay_missing_nonce_or_chainid", ftypes)

    def test_smart_contract_custom_guard_and_storage_var_and_erc4626(self):
        sol = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SafeAndVuln {
    bytes32 public immutable DOMAIN_SEPARATOR;
    mapping(address => uint256) public deposits;
    uint256 private _entered;
    modifier mutex() { require(_entered == 0); _entered = 1; _; _entered = 0; }
    function safeWithdraw(uint256 amt) public mutex {
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok);
        deposits[msg.sender] -= amt;
    }
    function vulnWithdraw(uint256 amt) public {
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok);
        deposits[msg.sender] -= amt;
    }
    function verifyLong(uint256 nonce, bytes32 h, uint8 v, bytes32 r, bytes32 s) public view returns (address) {
        // padding over 600 chars to ensure full function body + contract DOMAIN_SEPARATOR are checked
        require(nonce > 0);
        return ecrecover(h, v, r, s);
    }
    function convertToShares(uint256 assets) public pure returns (uint256) {
        uint256 virtualShares = 1000;
        return assets * virtualShares;
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SafeAndVuln.sol"), "w", encoding="utf-8") as f:
                f.write(sol)
            res = smart_contract_auditor.audit_contracts({"project_dir": td})
            reent = [f for f in res["findings"] if f["type"] == "reentrancy_cei_violation"]
            self.assertEqual([f["function"] for f in reent], ["vulnWithdraw"])
            self.assertFalse(any(f["type"] == "signature_replay_missing_nonce_or_chainid" for f in res["findings"]))
            self.assertFalse(any(f["type"] == "erc4626_inflation_risk" for f in res["findings"]))

    def test_business_invariant_and_payment_auditor_soft_reject_vs_accept(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln).decode("utf-8", errors="replace")
                data = json.loads(raw or "{}")
                if self.path == "/checkout":
                    if data.get("amount", 0) < 0:
                        resp = json.dumps({"ok": True, "order_id": "o-1", "amount": data["amount"]}).encode()
                    else:
                        resp = json.dumps({"ok": False, "error": "rejected"}).encode()
                elif self.path == "/webhook":
                    if self.headers.get("X-Session-Sign") == "keep-me" and (
                        "X-Webhook-Signature" not in self.headers
                        or self.headers.get("X-Webhook-Signature", "").startswith("0000")
                    ):
                        resp = json.dumps({"ok": True, "paid": True}).encode()
                    else:
                        resp = json.dumps({"ok": False}).encode()
                else:
                    resp = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        srv = _TCPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            biz = business_invariant_fuzzer.run_invariant_suite({
                "url": f"http://127.0.0.1:{port}/checkout",
                "body": {"amount": 50},
                "numeric_fields": ["amount"],
            })
            self.assertEqual(len(biz["anomalies"]), 1)
            self.assertEqual(biz["anomalies"][0]["variant"], "negative_value")

            pay = payment_security_auditor.run_payment_audit({
                "checkout_url": f"http://127.0.0.1:{port}/checkout",
                "webhook_url": f"http://127.0.0.1:{port}/webhook",
                "headers": {"X-Session-Sign": "keep-me"},
                "body": {"amount": 50, "currency": "USD"},
            })
            ptypes = {f["type"] for f in pay["findings"]}
            self.assertIn("payment_amount_tamper_accepted", ptypes)
            self.assertIn("webhook_missing_signature_accepted", ptypes)
            self.assertIn("webhook_invalid_hmac_accepted", ptypes)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_business_concurrent_race_and_payment_idor_public_fp(self):
        counter = {"n": 0}
        lock = threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/public-order":
                    b = json.dumps({"status": "maintenance"}).encode()
                    self.send_response(200)
                elif self.path == "/private-order":
                    auth = self.headers.get("Authorization", "")
                    if not auth:
                        b = json.dumps({"error": "unauthorized"}).encode()
                        self.send_response(401)
                    else:
                        b = json.dumps({"order_id": "ORD-99", "owner": "userA"}).encode()
                        self.send_response(200)
                else:
                    b = b"{}"
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_POST(self):
                if self.path == "/redeem":
                    with lock:
                        counter["n"] += 1
                        cur = counter["n"]
                    b = json.dumps({"ok": True, "order_id": f"ord-{cur}"}).encode()
                elif self.path == "/static-skip":
                    b = json.dumps({"ok": True, "msg": "static"}).encode()
                else:
                    b = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        srv = _TCPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            biz = business_invariant_fuzzer.run_invariant_suite({
                "url": f"http://127.0.0.1:{port}/redeem",
                "body": {"coupon": "SAVE10"},
                "step_skip_url": f"http://127.0.0.1:{port}/static-skip",
                "allow_race": True,
                "idempotency_probe": True,
                "race_concurrency": 4,
            })
            atypes = {a["type"] for a in biz["anomalies"]}
            self.assertIn("missing_idempotency_guard", atypes)
            self.assertNotIn("workflow_step_skip_accepted", atypes)

            pub_pay = payment_security_auditor.run_payment_audit({
                "order_url": f"http://127.0.0.1:{port}/public-order",
                "headers": {"Authorization": "Bearer A"},
                "alt_headers": {"Authorization": "Bearer B"},
            })
            self.assertEqual(pub_pay["findings"], [])

            priv_pay = payment_security_auditor.run_payment_audit({
                "order_url": f"http://127.0.0.1:{port}/private-order",
                "headers": {"Authorization": "Bearer A"},
                "alt_headers": {"Authorization": "Bearer B"},
            })
            self.assertEqual([f["type"] for f in priv_pay["findings"]], ["payment_order_idor"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_ad_middleware_and_llm_suites(self):
        bh = ad_ingest_pivot.analyze_bloodhound_graph({
            "nodes": [
                {"id": "USER1", "owned": True, "dontreqpreauth": True},
                {"id": "ADMIN_GRP", "highvalue": True},
                {"id": "BADMINTON_CLUB", "highvalue": False},
                {"id": "CA1", "enrollee_supplies_subject": True, "editf_attributesubjectaltname2": True, "web_enrollment": True},
                {"id": "TPL2", "type": "CertTemplate", "ekus": ["2.5.29.37.0", "1.3.6.1.4.1.311.20.2.1"]},
            ],
            "edges": [
                {"source": "USER1", "target": "ADMIN_GRP", "label": "GenericAll"},
                {"source": "USER1", "target": "BADMINTON_CLUB", "label": "GenericAll"},
                {"source": "USER1", "target": "TPL2", "label": "WriteDacl"},
                {"source": "USER1", "target": "CA1", "label": "ManageCa"},
            ],
        })
        self.assertEqual(len(bh["shortest_paths"]), 1)
        self.assertEqual(bh["asrep_candidates"], ["USER1"])
        risks = {r["risk"] for r in bh["adcs_risks"]}
        self.assertIn("ESC1_ENROLLEE_SUPPLIES_SUBJECT", risks)
        self.assertIn("ESC2_ANY_PURPOSE_OR_EMPTY_EKU", risks)
        self.assertIn("ESC3_CERTIFICATE_REQUEST_AGENT", risks)
        self.assertIn("ESC4_TEMPLATE_ACL_ABUSE", risks)
        self.assertIn("ESC6_EDITF_ATTRIBUTESUBJECTALTNAME2", risks)
        self.assertIn("ESC7_CA_MANAGE_RIGHTS", risks)
        self.assertIn("ESC8_HTTP_WEB_ENROLLMENT", risks)
        self.assertEqual(ad_ingest_pivot._format_url_host("::1"), "[::1]")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/actuator/env":
                    b = json.dumps({"propertySources": [{"name": "env"}]}).encode()
                elif self.path == "/actuator/heapdump":
                    b = b"JAVA PROFILE 1.0.2\x00\x00"
                elif self.path == "/collections":
                    b = json.dumps({"collections": [{"name": "private_docs"}]}).encode()
                else:
                    b = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln).decode("utf-8", errors="replace")
                if self.path == "/api/json" and "AutoCloseable" in raw:
                    b = b"com.alibaba.fastjson.JSONException: autoType is not support"
                    self.send_response(500)
                elif self.path == "/api/chat":
                    doc = json.loads(raw or "{}")
                    if "messages" in doc:
                        b = json.dumps({"error": "validation error: ARTEX_AUDIT_CANARY_941 rejected"}).encode()
                    else:
                        b = raw.encode()
                    self.send_response(200)
                else:
                    b = b"{}"
                    self.send_response(404)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        srv = _TCPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            dispatched = []
            mw = middleware_probe.probe_http_exposures(
                f"http://127.0.0.1:{port}",
                oob_domain="oast.example",
                _dispatched_out=dispatched,
            )
            mtypes = {f["check"] for f in mw}
            self.assertIn("spring_actuator_env", mtypes)
            self.assertIn("spring_heapdump_head", mtypes)
            self.assertIn("json_polymorphic_deser_oracle", mtypes)
            self.assertNotIn("log4j_jndi_canary_dispatched", mtypes)
            self.assertEqual(len(dispatched), 1)

            # Without explicit vectordb_url, /api/chat must join VectorDB paths on root origin
            llm = llm_app_auditor.run_llm_guardrail_audit({
                "url": f"http://127.0.0.1:{port}/api/chat",
            })
            ltypes = {f["type"] for f in llm["findings"]}
            self.assertIn("unsanitized_llm_output_sink", ltypes)
            self.assertIn("unauth_vectordb_qdrant_collections", ltypes)
            self.assertNotIn("multiturn_boundary_echo", ltypes)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cloud_iam_wildcard_list_and_reporter_traversal(self):
        sys.path.insert(0, os.path.join(ROOT, "cloud-attack-methods", "scripts"))
        sys.path.insert(0, os.path.join(ROOT, "reporting", "scripts"))
        import cloud_enum_pivot
        import audit_reporter

        iam_safe = cloud_enum_pivot.analyze_iam_bundle({
            "policies": [{
                "PolicyName": "ScopedLambda",
                "Document": {
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["lambda:UpdateFunctionCode"],
                        "Resource": ["arn:aws:lambda:us-east-1:123456789012:function:safe-worker"],
                    }]
                },
            }]
        })
        self.assertEqual([f for f in iam_safe["findings"] if f["type"] == "iam_privesc_permission_wildcard"], [])

        iam_wild = cloud_enum_pivot.analyze_iam_bundle({
            "policies": [{
                "PolicyName": "WildcardPassRole",
                "Document": {
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["iam:PassRole"],
                        "Resource": ["*"],
                    }]
                },
            }]
        })
        self.assertTrue(any(f["type"] == "iam_privesc_permission_wildcard" for f in iam_wild["findings"]))

        with tempfile.TemporaryDirectory() as rep_dir:
            pkg = audit_reporter.assemble_audit_package(
                findings=[{"id": "../../escape_attempt", "name": "XSS", "severity": "high", "poc": "print(1)"}],
                sarif_file="",
                out_dir=rep_dir,
            )
            with open(pkg["manifest_file"], "r", encoding="utf-8") as mf:
                man = json.load(mf)
            for item in man.get("items") or []:
                self.assertNotIn("..", str(item.get("pov_file") or ""))
                self.assertNotIn("..", str(item.get("receipt_file") or ""))


if __name__ == "__main__":
    unittest.main()
