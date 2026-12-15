#!/usr/bin/env python3
import http.server
import json
import os
import socket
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
                    if "sig" in "".join(self.headers.keys()).lower() and self.headers.get("X-Webhook-Signature", "").startswith("0000"):
                        resp = json.dumps({"ok": True, "paid": True}).encode()
                    elif "X-Webhook-Signature" not in self.headers:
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
            # Only negative amount truly accepted; zero/0.001 soft-rejected via {"ok": false} must be filtered!
            self.assertEqual(len(biz["anomalies"]), 1)
            self.assertEqual(biz["anomalies"][0]["variant"], "negative_value")

            pay = payment_security_auditor.run_payment_audit({
                "checkout_url": f"http://127.0.0.1:{port}/checkout",
                "webhook_url": f"http://127.0.0.1:{port}/webhook",
                "body": {"amount": 50, "currency": "USD"},
            })
            ptypes = {f["type"] for f in pay["findings"]}
            self.assertIn("payment_amount_tamper_accepted", ptypes)
            self.assertIn("webhook_missing_signature_accepted", ptypes)
            self.assertIn("webhook_invalid_hmac_accepted", ptypes)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_ad_middleware_and_llm_suites(self):
        bh = ad_ingest_pivot.analyze_bloodhound_graph({
            "nodes": [
                {"id": "USER1", "owned": True, "dontreqpreauth": True},
                {"id": "ADMIN_GRP", "highvalue": True},
                {"id": "CA1", "editf_attributesubjectaltname2": True},
            ],
            "edges": [{"source": "USER1", "target": "ADMIN_GRP", "label": "GenericAll"}],
        })
        self.assertEqual(len(bh["shortest_paths"]), 1)
        self.assertEqual(bh["asrep_candidates"], ["USER1"])
        self.assertEqual(bh["adcs_risks"][0]["risk"], "ESC6_EDITF_ATTRIBUTESUBJECTALTNAME2")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/actuator/env":
                    b = json.dumps({"propertySources": [{"name": "env"}]}).encode()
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
                if "AutoCloseable" in raw:
                    b = b"com.alibaba.fastjson.JSONException: autoType is not support"
                    self.send_response(500)
                else:
                    b = raw.encode()
                    self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        srv = _TCPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            mw = middleware_probe.probe_http_exposures(f"http://127.0.0.1:{port}")
            mtypes = {f["check"] for f in mw}
            self.assertIn("spring_actuator_env", mtypes)
            self.assertIn("json_polymorphic_deser_oracle", mtypes)

            llm = llm_app_auditor.run_llm_guardrail_audit({
                "url": f"http://127.0.0.1:{port}/chat",
                "vectordb_url": f"http://127.0.0.1:{port}",
            })
            ltypes = {f["type"] for f in llm["findings"]}
            self.assertIn("unsanitized_llm_output_sink", ltypes)
            self.assertIn("unauth_vectordb_qdrant_collections", ltypes)
        finally:
            srv.shutdown()
            srv.server_close()


    def test_cloud_iam_wildcard_list_and_reporter_traversal(self):
        sys.path.insert(0, os.path.join(ROOT, "cloud-attack-methods", "scripts"))
        sys.path.insert(0, os.path.join(ROOT, "reporting", "scripts"))
        import cloud_enum_pivot
        import audit_reporter

        # List resource WITHOUT '*' must NOT false-positive as iam_privesc_permission_wildcard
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

        # audit_reporter must sanitize traversal finding ids cleanly inside output directory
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
