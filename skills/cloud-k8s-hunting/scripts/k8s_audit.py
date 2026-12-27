#!/usr/bin/env python3
"""
k8s_audit.py - Read-Only Kubernetes Control-Plane, etcd & Container Escape Posture Auditor
===========================================================================================
Audits within explicitly authorized scope:
  1. Kubernetes API Server (:6443 / custom): /version, /api/v1/namespaces, SelfSubjectRulesReview (auth can-i matrix)
  2. Kubelet (:10250): /pods, /runningpods/, /metrics anonymous access checks
  3. etcd (:2379): /version, /health, /v2/keys, /v3/kv/range TLS client-auth enforcement
  4. Docker TCP API (:2375) & runtime container breakout posture (/proc/self/status CapEff CAP_SYS_ADMIN, docker.sock, release_agent)
"""

import argparse
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    check_ssrf_url as _guard_url,
    guarded_urlopen as _guarded_urlopen,
    enforce_program_profile as _enforce_program_profile,
)


def _ctx_noverify():
    insecure = os.environ.get("ARTEX_INSECURE_TLS", "").strip() == "1"
    has_proxy = any(
        os.environ.get(k, "").strip()
        for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    )
    c = ssl.create_default_context()
    if insecure or has_proxy:
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    return c


def _http_get(url: str, headers: dict | None = None, timeout: float = 5.0, method: str = "GET", body: bytes | None = None) -> dict:
    _enforce_program_profile(url, method=method)
    _guard_url(url)
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    ctx = _ctx_noverify() if url.startswith("https://") else None
    try:
        with _guarded_urlopen(req, timeout=timeout, context=ctx, method=method) as resp:
            raw = resp.read(32768).decode("utf-8", errors="replace")
            return {"url": url, "status": resp.status, "body": raw}
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code, "body": e.read(8192).decode("utf-8", errors="replace")}
    except Exception as e:
        return {"url": url, "status": 0, "error": str(e)}


def audit_apiserver(base_url: str, bearer_token: str = "", namespace: str = "default", mode: str = "non_destructive") -> dict:
    base = base_url.rstrip("/")
    hdrs = {"User-Agent": os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}
    if bearer_token:
        hdrs["Authorization"] = f"Bearer {bearer_token}"

    ver = _http_get(f"{base}/version", hdrs)
    ns = _http_get(f"{base}/api/v1/namespaces", hdrs)
    pods = _http_get(f"{base}/api/v1/namespaces/{urllib.parse.quote(namespace)}/pods", hdrs)
    crb = _http_get(f"{base}/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", hdrs)
    webhooks = _http_get(f"{base}/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", hdrs)

    # SelfSubjectRulesReview (auth can-i --list equivalent)
    ssrr_body = json.dumps({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SelfSubjectRulesReview",
        "spec": {"namespace": namespace},
    }).encode("utf-8")
    ssrr_hdrs = dict(hdrs)
    ssrr_hdrs["Content-Type"] = "application/json"
    ssrr = _http_get(f"{base}/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", ssrr_hdrs, method="POST", body=ssrr_body)

    ssar_results = []
    attempt_outcomes = []
    if mode == "maximum_destructive":
        for verb, res_name in (("create", "pods"), ("create", "pods/exec"), ("get", "secrets"), ("create", "clusterrolebindings")):
            ssar_body = json.dumps({
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SelfSubjectAccessReview",
                "spec": {"resourceAttributes": {"namespace": namespace, "verb": verb, "resource": res_name}},
            }).encode("utf-8")
            sr = _http_get(f"{base}/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", ssrr_hdrs, method="POST", body=ssar_body)
            allowed = False
            if sr.get("status") in (200, 201):
                try:
                    allowed = bool((json.loads(sr.get("body") or "{}").get("status") or {}).get("allowed"))
                except Exception:
                    allowed = False
            ssar_results.append({"verb": verb, "resource": res_name, "status": sr.get("status"), "allowed": allowed})
            attempt_outcomes.append({"strategy": f"k8s_ssar_{verb}_{res_name}", "status": sr.get("status"), "success": allowed})

    dangerous_rules = []
    if ssrr.get("status") in (200, 201):
        try:
            doc = json.loads(ssrr.get("body") or "{}")
            for rule in (doc.get("status") or {}).get("resourceRules") or []:
                res = set(rule.get("resources") or [])
                verbs = set(rule.get("verbs") or [])
                if res.intersection({"secrets", "pods/exec", "clusterrolebindings", "roles", "*", "nodes/proxy"}) or "*" in verbs:
                    dangerous_rules.append(rule)
        except Exception:
            pass

    git_version = ""
    ver_platform = ""
    if ver.get("status") == 200 and ver.get("body"):
        try:
            vdoc = json.loads(ver.get("body") or "{}")
            git_version = str(vdoc.get("gitVersion") or "").strip()
            ver_platform = str(vdoc.get("platform") or "").strip()
        except Exception:
            pass

    return {
        "version_status": ver.get("status"),
        "git_version": git_version,
        "platform": ver_platform,
        "namespaces_exposed": ns.get("status") == 200,
        "pods_exposed": pods.get("status") == 200,
        "clusterrolebindings_exposed": crb.get("status") == 200,
        "validating_webhooks_exposed": webhooks.get("status") == 200,
        "self_subject_rules_status": ssrr.get("status"),
        "self_subject_access_reviews": ssar_results,
        "dangerous_can_i_rules": dangerous_rules,
        "attempt_outcomes": attempt_outcomes,
    }


def audit_kubelet(host: str, port: int = 10250, bearer_token: str = "") -> dict:
    _ua = os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    hdr_sets = [("unauth", {"User-Agent": _ua})]
    if bearer_token:
        hdr_sets.append(("bearer", {"User-Agent": _ua, "Authorization": f"Bearer {bearer_token}"}))
    for auth_kind, hdrs in hdr_sets:
        for p in (port, 10255):
            for scheme in ("https", "http"):
                for ep in ("/pods", "/runningpods/", "/metrics"):
                    pods = _http_get(f"{scheme}://{host}:{p}{ep}", headers=hdrs)
                    if pods.get("status") == 200 and (
                        '"PodList"' in pods.get("body", "")
                        or '"items"' in pods.get("body", "")
                        or (ep == "/metrics" and ("kubelet_" in pods.get("body", "") or "go_" in pods.get("body", "")))
                    ):
                        return {
                            "url": pods["url"],
                            "port": p,
                            "auth_mode": auth_kind,
                            "unauth_pods_exposed": auth_kind == "unauth",
                            "pods_exposed": True,
                            "sample": pods["body"][:400],
                        }
    return {"unauth_pods_exposed": False, "pods_exposed": False}


def audit_etcd(host: str, port: int = 2379) -> dict:
    for scheme in ("http", "https"):
        ver = _http_get(f"{scheme}://{host}:{port}/version")
        if ver.get("status") == 200 and "etcdserver" in ver.get("body", ""):
            kv = _http_get(f"{scheme}://{host}:{port}/v2/keys/?recursive=true")
            v3 = _http_get(
                f"{scheme}://{host}:{port}/v3/kv/range",
                headers={"Content-Type": "application/json"},
                method="POST",
                body=b'{"key":"AA==","range_end":"AA==","limit":5}',
            )
            return {
                "url": ver["url"],
                "etcd_exposed": True,
                "version_info": ver["body"][:250],
                "v2_keys_readable": kv.get("status") == 200,
                "v3_kv_readable": v3.get("status") == 200,
            }
    return {"etcd_exposed": False}


def audit_docker_tcp(host: str, port: int = 2375) -> dict:
    candidates = [(port, "http")]
    if port == 2375:
        candidates.append((2376, "https"))
    for p, scheme in candidates:
        ver = _http_get(f"{scheme}://{host}:{p}/version")
        if ver.get("status") == 200 and "ApiVersion" in ver.get("body", ""):
            ps = _http_get(f"{scheme}://{host}:{p}/containers/json?all=1")
            return {"url": ver["url"], "port": p, "tls": scheme == "https", "unauth_docker_api": True, "containers_readable": ps.get("status") == 200}
    return {"unauth_docker_api": False}


def audit_local_container_escape_posture() -> dict:
    """Read-only inspection of current Linux/container isolation capabilities (CAP_SYS_ADMIN, CAP_SYS_PTRACE, CAP_NET_ADMIN, docker.sock, SA token)."""
    cap_eff = ""
    has_cap_sys_admin = False
    has_cap_ptrace = False
    has_cap_net_admin = False
    if os.path.isfile("/proc/self/status"):
        try:
            txt = open("/proc/self/status", "r", encoding="utf-8", errors="replace").read()
            m = re.search(r"^CapEff:\s*([0-9a-fA-F]+)", txt, re.M)
            if m:
                cap_eff = m.group(1)
                cap_val = int(cap_eff, 16)
                has_cap_net_admin = bool(cap_val & (1 << 12))
                has_cap_ptrace = bool(cap_val & (1 << 19))
                has_cap_sys_admin = bool(cap_val & (1 << 21))
        except Exception:
            pass
    sa_tok = ""
    sa_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    if os.path.isfile(sa_path):
        try:
            sa_tok = open(sa_path, "r", encoding="utf-8", errors="replace").read().strip()
        except Exception:
            pass
    docker_sock = os.path.exists("/var/run/docker.sock")
    crio_sock = os.path.exists("/var/run/crio/crio.sock") or os.path.exists("/run/containerd/containerd.sock")
    host_pid = os.path.exists("/proc/1/root") and os.path.samefile("/proc/1/root", "/") if hasattr(os, "samefile") else False
    return {
        "cap_eff": cap_eff,
        "has_cap_sys_admin": has_cap_sys_admin,
        "has_cap_ptrace": has_cap_ptrace,
        "has_cap_net_admin": has_cap_net_admin,
        "docker_sock_mounted": docker_sock,
        "container_runtime_sock_mounted": crio_sock,
        "host_pid_shared": host_pid,
        "service_account_token_present": bool(sa_tok),
    }


def main():
    ap = argparse.ArgumentParser(description="ARTEX Kubernetes & Container Escape Auditor")
    ap.add_argument("--config-json", default="")
    args = ap.parse_args()
    if args.config_json and os.path.isfile(args.config_json):
        cfg = json.loads(open(args.config_json, "r", encoding="utf-8").read())
    elif args.config_json:
        cfg = json.loads(args.config_json)
    else:
        cfg = json.loads(open(0, encoding="utf-8").read() or "{}")

    host = str(cfg.get("host") or "").strip()
    apiserver_url = str(cfg.get("apiserver_url") or (f"https://{host}:6443" if host else ""))
    token = str(cfg.get("token") or "")
    namespace = str(cfg.get("namespace") or "default")
    mode = str(cfg.get("exploitation_mode") or "non_destructive").strip().lower()
    if mode not in ("dry_run", "non_destructive", "maximum_destructive"):
        mode = "non_destructive"

    findings = []
    apiserver_res = audit_apiserver(apiserver_url, token, namespace, mode=mode) if apiserver_url else {}
    res = {
        "status": "completed",
        "exploitation_mode": mode,
        "apiserver": apiserver_res,
        "kubelet": audit_kubelet(host, int(cfg.get("kubelet_port") or 10250), token) if host else {},
        "etcd": audit_etcd(host, int(cfg.get("etcd_port") or 2379)) if host else {},
        "docker_tcp": audit_docker_tcp(host, int(cfg.get("docker_port") or 2375)) if host else {},
        "container_posture": audit_local_container_escape_posture() if cfg.get("check_local_posture") else {},
        "attempt_outcomes": list(apiserver_res.get("attempt_outcomes") or []),
    }

    if res["etcd"].get("etcd_exposed") and (res["etcd"].get("v2_keys_readable") or res["etcd"].get("v3_kv_readable")):
        findings.append({"class": "CREDENTIAL_REUSE", "severity": "CRITICAL", "title": "Unauthenticated etcd cluster read exposure (:2379)"})
    if res["kubelet"].get("unauth_pods_exposed"):
        findings.append({"class": "PRIV_ESCALATION", "severity": "CRITICAL", "title": "Unauthenticated Kubelet API exposed (:10250)"})
    if res["docker_tcp"].get("unauth_docker_api"):
        findings.append({"class": "CODE_EXECUTION", "severity": "CRITICAL", "title": "Unauthenticated Docker TCP Daemon exposed (:2375)"})
    if res["apiserver"].get("namespaces_exposed") or res["apiserver"].get("pods_exposed"):
        exposed_parts = [p for p, ok in (("namespaces", res["apiserver"].get("namespaces_exposed")), ("pods", res["apiserver"].get("pods_exposed"))) if ok]
        findings.append({"class": "INFO_LEAK", "severity": "HIGH", "title": f"Kubernetes API Server exposes cluster {'/'.join(exposed_parts)}"})
    if res["apiserver"].get("clusterrolebindings_exposed"):
        findings.append({"class": "PRIV_ESCALATION", "severity": "MEDIUM", "title": "Kubernetes ClusterRoleBindings list exposed for RBAC escalation mapping"})
    if res["apiserver"].get("dangerous_can_i_rules"):
        findings.append({"class": "PRIV_ESCALATION", "severity": "HIGH", "title": "Kubernetes RBAC over-privileged SelfSubjectRulesReview capabilities"})
    if res["container_posture"].get("has_cap_sys_admin") or res["container_posture"].get("docker_sock_mounted"):
        findings.append({"class": "PRIV_ESCALATION", "severity": "HIGH", "title": "Container escape risk (CAP_SYS_ADMIN or docker.sock mounted)"})

    res["findings"] = findings
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
