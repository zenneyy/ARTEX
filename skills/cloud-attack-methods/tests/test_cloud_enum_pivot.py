import importlib.util
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "cloud_enum_pivot.py"
spec = importlib.util.spec_from_file_location("cloud_enum_pivot", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(mod)


class _IMDSHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path.startswith("/latest/meta-data/iam/security-credentials/"):
            tok = self.headers.get("X-aws-ec2-metadata-token")
            if tok == "imds-v2-secret-token":
                body = b"artex-lab-role"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(401)
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_PUT(self):
        if self.path == "/latest/api/token":
            body = b"imds-v2-secret-token"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def test_imds_v1_to_v2_closed_loop_fallback(monkeypatch):
    monkeypatch.setenv("ARTEX_ALLOW_PRIVATE_LAB", "1")
    monkeypatch.setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _IMDSHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        res = mod._probe_imds_fallback({"imds_urls": [base]})
        assert any(f.get("type") == "imdsv2_token_retrieved" and "artex-lab-role" in f.get("sample", "") for f in res["findings"])
        outcomes = res["attempt_outcomes"]
        assert any(o.get("strategy") == "imdsv1_get" and o.get("status") == 401 and not o.get("success") for o in outcomes)
        assert any(o.get("strategy") == "imdsv2_put_token" and o.get("success") is True for o in outcomes)
    finally:
        srv.shutdown()
        srv.server_close()


def test_analyze_iam_bundle_detects_wildcard_and_privesc_edges():
    doc = {
        "roles": [{
            "RoleName": "WeakAdminRole",
            "AssumeRolePolicyDocument": {
                "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]
            },
        }],
        "policies": [{
            "PolicyName": "PassRoleAll",
            "Document": {
                "Statement": [{"Effect": "Allow", "Action": ["iam:PassRole", "sts:AssumeRole"], "Resource": "*"}]
            },
        }],
    }
    res = mod.analyze_iam_bundle(doc)
    types = {f["type"] for f in res["findings"]}
    assert "wildcard_trust_policy_no_condition" in types
    assert "iam_privesc_permission_wildcard" in types
