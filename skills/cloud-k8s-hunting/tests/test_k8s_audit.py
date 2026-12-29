import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "k8s_audit.py"
spec = importlib.util.spec_from_file_location("k8s_audit", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(mod)


class _K8sHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_json(self, code: int, payload: dict):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/version":
            self._send_json(200, {"gitVersion": "v1.30.2", "platform": "linux/amd64"})
        elif self.path == "/api/v1/namespaces":
            self._send_json(200, {"items": [{"metadata": {"name": "default"}}]})
        elif self.path == "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
            self._send_json(200, {"items": []})
        elif self.path == "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations":
            self._send_json(200, {"items": []})
        elif self.path == "/pods":
            self._send_json(200, {"kind": "PodList", "items": []})
        elif self.path == "/metrics":
            raw = b"kubelet_running_pods 2\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self._send_json(403, {"message": "forbidden"})

    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(ln) if ln > 0 else b"{}"
        if self.path == "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews":
            self._send_json(200, {
                "status": {
                    "resourceRules": [{"verbs": ["get", "create"], "resources": ["secrets", "pods/exec"]}]
                }
            })
        elif self.path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
            doc = json.loads(body.decode("utf-8"))
            res = ((doc.get("spec") or {}).get("resourceAttributes") or {}).get("resource", "")
            self._send_json(200, {"status": {"allowed": res == "secrets"}})
        else:
            self._send_json(404, {})


def test_audit_apiserver_mode_scaling_and_rbac(monkeypatch):
    monkeypatch.setenv("ARTEX_ALLOW_PRIVATE_LAB", "1")
    monkeypatch.setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _K8sHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        dry = mod.audit_apiserver(base, bearer_token="tok", namespace="default", mode="non_destructive", dry_run=True)
        assert dry["dry_run_skipped_posts"] is True
        assert dry["self_subject_rules_status"] == 0

        non_dest = mod.audit_apiserver(base, bearer_token="tok", namespace="default", mode="non_destructive")
        assert non_dest["git_version"] == "v1.30.2"
        assert non_dest["clusterrolebindings_exposed"] is True
        assert non_dest["validating_webhooks_exposed"] is True
        assert len(non_dest["dangerous_can_i_rules"]) == 1
        assert non_dest["self_subject_access_reviews"] == []

        max_dest = mod.audit_apiserver(base, bearer_token="tok", namespace="default", mode="maximum_destructive")
        assert len(max_dest["self_subject_access_reviews"]) == 4
        assert any(r["resource"] == "secrets" and r["allowed"] is True for r in max_dest["self_subject_access_reviews"])
        assert len(max_dest["attempt_outcomes"]) == 4

        kub = mod.audit_kubelet("127.0.0.1", port=srv.server_port, bearer_token="tok")
        assert kub["unauth_pods_exposed"] is True
        eps = {e["endpoint"] for e in kub["exposed_endpoints"]}
        assert {"/pods", "/metrics"}.issubset(eps)
    finally:
        srv.shutdown()
        srv.server_close()
