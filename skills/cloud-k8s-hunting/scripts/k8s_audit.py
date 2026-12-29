#!/usr/bin/env python3
"""
k8s_audit.py - Read-Only Kubernetes Control-Plane, etcd & Container Escape Posture Auditor
===========================================================================================
Audits within explicitly authorized scope:
  1. Kubernetes API Server (:6443 / custom): /version, /api/v1/namespaces, SelfSubjectRulesReview (auth can-i matrix)
  2. Kubelet (:10250): /pods, /runningpods/, /metrics anonymous & bearer access checks
  3. etcd (:2379): /version, /health, /v2/keys, /v3/kv/range TLS client-auth & bearer token enforcement
  4. Docker TCP API (:2375/:2376) & runtime container breakout posture (/proc/self/status CapEff CAP_SYS_ADMIN, docker.sock, release_agent)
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


def _locate_common_dir() -> str:
    candidates = []
    skill_dir = (os.environ.get("ARTEX_SKILL_DIR") or "").strip()
    if skill_dir:
        candidates.append(os.path.join(skill_dir, "_common"))
    candidates.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common")))
    skills_path = (os.environ.get("ARTEX_SKILLS_PATH") or "").strip()
    if skills_path:
        candidates.append(os.path.join(skills_path, "_common"))
    for cand in candidates:
        if os.path.isdir(cand):
            return cand
    return candidates[0]


_COMMON_DIR = _locate_common_dir()
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (  # noqa: E402
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_url as _guard_url,
    default_user_agent as _default_ua,
    enforce_program_profile as _enforce_program_profile,
    guarded_urlopen as _guarded_urlopen,
)


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _truncate_limit(default_limit: int) -> int:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return default_limit
    try:
        return int(raw)
    except ValueError:
        return default_limit


def _read_body_bytes(resp, default_limit: int) -> str:
    lim = _truncate_limit(default_limit)
    raw = resp.read() if lim <= 0 else resp.read(lim)
    return raw.decode("utf-8", errors="replace")


def _truncate_text(text: str, default_limit: int) -> str:
    lim = _truncate_limit(default_limit)
    if lim <= 0:
        return text
    return text[:lim]


def _ctx_ssl(insecure: bool = False) -> ssl.SSLContext:
    c = ssl.create_default_context()
    if insecure or (os.environ.get("ARTEX_INSECURE_TLS") or "").strip() == "1":
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    return c


def _http_get(
    url: str,
    headers: dict | None = None,
    timeout: float = 5.0,
    method: str = "GET",
    body: bytes | None = None,
    insecure: bool = False,
) -> dict:
    allow_internal = _guard_allow_internal()
    _enforce_program_profile(url, method=method, allow_internal=allow_internal)
    _guard_url(url, allow_internal=allow_internal)
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    ctx = _ctx_ssl(insecure=insecure) if url.startswith("https://") else None
    eff_timeout = _scaled_timeout(timeout)
    try:
        with _guarded_urlopen(req, timeout=eff_timeout, context=ctx, method=method, allow_internal=allow_internal) as resp:
            return {"url": url, "status": resp.status, "body": _read_body_bytes(resp, 32768)}
    except ValueError:
        raise
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code, "body": _read_body_bytes(e, 8192)}
    except Exception as e:
        return {"url": url, "status": 0, "error": str(e)}


def audit_apiserver(
    base_url: str,
    bearer_token: str = "",
    namespace: str = "default",
    mode: str = "non_destructive",
    dry_run: bool = False,
    insecure: bool = False,
) -> dict:
    base = base_url.rstrip("/")
    hdrs = {"User-Agent": _default_ua()}
    if bearer_token:
        hdrs["Authorization"] = f"Bearer {bearer_token}"

    is_dry = dry_run or mode == "dry_run"
    ver = _http_get(f"{base}/version", hdrs, insecure=insecure)
    ns = _http_get(f"{base}/api/v1/namespaces", hdrs, insecure=insecure)
    pods = _http_get(f"{base}/api/v1/namespaces/{urllib.parse.quote(namespace)}/pods", hdrs, insecure=insecure)
    crb = _http_get(f"{base}/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", hdrs, insecure=insecure)
    webhooks = _http_get(f"{base}/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", hdrs, insecure=insecure)

    ssrr: dict = {"status": 0}
    ssar_results = []
    attempt_outcomes = []
    if not is_dry:
        ssrr_body = json.dumps({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectRulesReview",
            "spec": {"namespace": namespace},
        }).encode("utf-8")
        ssrr_hdrs = dict(hdrs)
        ssrr_hdrs["Content-Type"] = "application/json"
        ssrr = _http_get(f"{base}/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", ssrr_hdrs, method="POST", body=ssrr_body, insecure=insecure)

        if mode == "maximum_destructive":
            for verb, res_name in (("create", "pods"), ("create", "pods/exec"), ("get", "secrets"), ("create", "clusterrolebindings")):
                ssar_body = json.dumps({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectAccessReview",
                    "spec": {"resourceAttributes": {"namespace": namespace, "verb": verb, "resource": res_name}},
                }).encode("utf-8")
                sr = _http_get(f"{base}/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", ssrr_hdrs, method="POST", body=ssar_body, insecure=insecure)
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

    apiserver_out = {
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
        "dry_run_skipped_posts": is_dry,
    }
    if ver.get("error"):
        apiserver_out["version_error"] = ver["error"]
    return apiserver_out


def audit_kubelet(host: str, port: int = 10250, bearer_token: str = "", insecure: bool = False) -> dict:
    ua = _default_ua()
    hdr_sets = [("unauth", {"User-Agent": ua})]
    if bearer_token:
        hdr_sets.append(("bearer", {"User-Agent": ua, "Authorization": f"Bearer {bearer_token}"}))

    exposed_endpoints = []
    ports = [port] if port == 10255 else [port, 10255]
    for auth_kind, hdrs in hdr_sets:
        for p in ports:
            for ep in ("/pods", "/runningpods/", "/metrics"):
                for scheme in ("https", "http"):
                    pods = _http_get(f"{scheme}://{host}:{p}{ep}", headers=hdrs, insecure=insecure)
                    body = pods.get("body", "")
                    if pods.get("status") == 200 and (
                        '"PodList"' in body
                        or '"items"' in body
                        or (ep == "/metrics" and ("kubelet_" in body or "go_" in body))
                    ):
                        exposed_endpoints.append({
                            "url": pods["url"],
                            "port": p,
                            "endpoint": ep,
                            "auth_mode": auth_kind,
                            "is_pods_api": ep in ("/pods", "/runningpods/"),
                            "sample": _truncate_text(body, 400),
                        })
                        break
    if exposed_endpoints:
        # Prefer unauth /pods or /runningpods/ as primary summary entry
        best = sorted(
            exposed_endpoints,
            key=lambda x: (0 if x["auth_mode"] == "unauth" else 1, 0 if x["is_pods_api"] else 1),
        )[0]
        return {
            "url": best["url"],
            "port": best["port"],
            "auth_mode": best["auth_mode"],
            "unauth_pods_exposed": any(e["auth_mode"] == "unauth" and e["is_pods_api"] for e in exposed_endpoints),
            "pods_exposed": any(e["is_pods_api"] for e in exposed_endpoints),
            "exposed_endpoints": exposed_endpoints,
            "sample": best["sample"],
        }
    return {"unauth_pods_exposed": False, "pods_exposed": False, "exposed_endpoints": []}


def audit_etcd(host: str, port: int = 2379, bearer_token: str = "", dry_run: bool = False, insecure: bool = False) -> dict:
    hdrs: dict[str, str] = {"User-Agent": _default_ua()}
    if bearer_token:
        hdrs["Authorization"] = f"Bearer {bearer_token}"
    for scheme in ("http", "https"):
        ver = _http_get(f"{scheme}://{host}:{port}/version", headers=hdrs, insecure=insecure)
        if ver.get("status") == 200 and "etcdserver" in ver.get("body", ""):
            kv = _http_get(f"{scheme}://{host}:{port}/v2/keys/?recursive=true", headers=hdrs, insecure=insecure)
            v3_readable = False
            if not dry_run:
                v3_hdrs = dict(hdrs)
                v3_hdrs["Content-Type"] = "application/json"
                v3 = _http_get(
                    f"{scheme}://{host}:{port}/v3/kv/range",
                    headers=v3_hdrs,
                    method="POST",
                    body=b'{"key":"AA==","range_end":"AA==","limit":5}',
                    insecure=insecure,
                )
                v3_readable = v3.get("status") == 200 and ("kvs" in v3.get("body", "") or "header" in v3.get("body", ""))
            return {
                "url": ver["url"],
                "etcd_exposed": True,
                "version_info": _truncate_text(ver["body"], 250),
                "v2_keys_readable": kv.get("status") == 200,
                "v3_kv_readable": v3_readable,
            }
    return {"etcd_exposed": False}


def audit_docker_tcp(host: str, port: int = 2375, insecure: bool = False) -> dict:
    candidates = [(port, "http")]
    if port == 2375:
        candidates.append((2376, "https"))
    for p, scheme in candidates:
        ver = _http_get(f"{scheme}://{host}:{p}/version", insecure=insecure)
        if ver.get("status") == 200 and "ApiVersion" in ver.get("body", ""):
            ps = _http_get(f"{scheme}://{host}:{p}/containers/json?all=1", insecure=insecure)
            return {
                "url": ver["url"],
                "port": p,
                "tls": scheme == "https",
                "unauth_docker_api": True,
                "containers_readable": ps.get("status") == 200,
            }
    return {"unauth_docker_api": False}


def audit_local_container_escape_posture() -> dict:
    """Read-only inspection of current Linux/container isolation capabilities (CAP_SYS_ADMIN, CAP_SYS_PTRACE, CAP_NET_ADMIN, docker.sock, SA token)."""
    cap_eff = ""
    has_cap_sys_admin = False
    has_cap_ptrace = False
    has_cap_net_admin = False
    if os.path.isfile("/proc/self/status"):
        try:
            with open("/proc/self/status", "r", encoding="utf-8", errors="replace") as f:
                txt = f.read()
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
            with open(sa_path, "r", encoding="utf-8", errors="replace") as f:
                sa_tok = f.read().strip()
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


def main() -> int:
    ap = argparse.ArgumentParser(description="ARTEX Kubernetes & Container Escape Auditor")
    ap.add_argument("--config-json", default="")
    ap.add_argument("--host", default="")
    ap.add_argument("--apiserver-url", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--exploitation-mode", default="")
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    try:
        if args.config_json:
            if os.path.isfile(args.config_json):
                with open(args.config_json, "r", encoding="utf-8", errors="replace") as cf:
                    cfg = json.loads(cf.read() or "{}")
            else:
                cfg = json.loads(args.config_json)
        else:
            raw_stdin = sys.stdin.buffer.read().decode("utf-8", errors="replace")
            cfg = json.loads(raw_stdin or "{}")
    except Exception as exc:
        print(json.dumps({"status": "error", "error": f"invalid config JSON: {exc}"}))
        return 1

    if args.host:
        cfg["host"] = args.host
    if args.apiserver_url:
        cfg["apiserver_url"] = args.apiserver_url
    if args.dry_run:
        cfg["dry_run"] = True
    if args.exploitation_mode:
        cfg["exploitation_mode"] = args.exploitation_mode
    if args.insecure:
        cfg["insecure"] = True

    host = str(cfg.get("host") or "").strip()
    apiserver_url = str(cfg.get("apiserver_url") or (f"https://{host}:6443" if host else ""))
    token = str(cfg.get("token") or "")
    namespace = str(cfg.get("namespace") or "default")
    mode = str(cfg.get("exploitation_mode") or "non_destructive").strip().lower()
    if mode not in ("dry_run", "non_destructive", "maximum_destructive"):
        mode = "non_destructive"
    dry_run = bool(cfg.get("dry_run", False)) or mode == "dry_run"
    insecure = bool(cfg.get("insecure", False))

    findings = []
    try:
        apiserver_res = audit_apiserver(apiserver_url, token, namespace, mode=mode, dry_run=dry_run, insecure=insecure) if apiserver_url else {}
        res = {
            "status": "completed",
            "exploitation_mode": mode,
            "dry_run": dry_run,
            "apiserver": apiserver_res,
            "kubelet": audit_kubelet(host, int(cfg.get("kubelet_port") or 10250), token, insecure=insecure) if host else {},
            "etcd": audit_etcd(host, int(cfg.get("etcd_port") or 2379), bearer_token=token, dry_run=dry_run, insecure=insecure) if host else {},
            "docker_tcp": audit_docker_tcp(host, int(cfg.get("docker_port") or 2375), insecure=insecure) if host else {},
            "container_posture": audit_local_container_escape_posture() if cfg.get("check_local_posture") else {},
            "attempt_outcomes": list(apiserver_res.get("attempt_outcomes") or []),
        }
    except ValueError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False))
        return 1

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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
