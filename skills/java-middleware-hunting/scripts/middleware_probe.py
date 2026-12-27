#!/usr/bin/env python3
"""
middleware_probe.py - Non-Destructive Java/Middleware & Service Configuration Exposure Auditor
==================================================================================================
Performs read-only & non-destructive oracle probes for enterprise middleware & services:
  - Spring Boot Actuator (/actuator, /actuator/env, /actuator/mappings, /actuator/gateway/routes, /actuator/heapdump)
  - Nacos configuration/auth paths (/nacos/v1/auth/users), Jolokia (/jolokia/version), Swagger (/v3/api-docs)
  - Shiro rememberMe header parsing oracle (benign deleteMe confirmation only)
  - Fastjson/Jackson error disclosure & autotype parser oracle probes (malformed class/marker)
  - Log4j2 JNDI OAST canary header probe (strictly non-destructive DNS callback when oob_domain set)
  - Read-only TCP banner checks for Redis (:6379) & AMQP (:5672) when target host is authorized
"""

import argparse
import base64
import ipaddress
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_host as _guard_host,
    default_user_agent as _default_ua,
    guarded_urlopen as _guarded_urlopen,
    enforce_program_profile as _enforce_program_profile,
)


COMMON_PATHS = [
    ("spring_actuator_root", "/actuator"),
    ("spring_actuator_env", "/actuator/env"),
    ("spring_actuator_mappings", "/actuator/mappings"),
    ("spring_actuator_gateway_routes", "/actuator/gateway/routes"),
    ("spring_heapdump_head", "/actuator/heapdump"),
    ("jolokia_version", "/jolokia/version"),
    ("nacos_auth_users", "/nacos/v1/auth/users?pageNo=1&pageSize=5"),
    ("swagger_api_docs", "/v3/api-docs"),
]


def _ctx():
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


def _host_allowed(host: str) -> bool:
    try:
        _guard_host(host, allow_internal=_guard_allow_internal())
        _enforce_program_profile(f"tcp://{host}:80/", method="GET", allowed_schemes={"tcp", "http", "https"}, allow_internal=_guard_allow_internal())
        return True
    except Exception:
        return False


def _probe_request(url: str, method: str = "GET", headers: dict | None = None, body: bytes | None = None) -> tuple[int, str, str]:
    try:
        _enforce_program_profile(url, method=method, allow_internal=_guard_allow_internal())
    except Exception:
        return 0, "", ""
    hdrs = {"User-Agent": _default_ua()}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
    try:
        with _guarded_urlopen(req, timeout=5.0, context=_ctx() if url.startswith("https://") else None, method=method, allow_internal=_guard_allow_internal()) as resp:
            txt = "" if method == "HEAD" else resp.read(16384).decode("utf-8", errors="replace")
            return resp.status, str(resp.headers.get_all("Set-Cookie") or ""), txt
    except urllib.error.HTTPError as e:
        txt = "" if method == "HEAD" else e.read(8192).decode("utf-8", errors="replace")
        return e.code, str(e.headers.get_all("Set-Cookie") or ""), txt
    except Exception:
        return 0, "", ""


def probe_http_exposures(base_url: str, oob_domain: str = "") -> list[dict]:
    base = base_url.rstrip("/")
    findings = []
    for name, path in COMMON_PATHS:
        url = base + path
        method = "HEAD" if "heapdump" in name else "GET"
        status, _, body = _probe_request(url, method=method)
        if status == 200 and (method == "HEAD" or any(k in body for k in ('"beans"', '"propertySources"', '"contexts"', '"_links"', '"openapi"', '"username"', '"agent"', '"route_id"'))):
            findings.append({
                "check": name,
                "url": url,
                "status": status,
                "severity": "HIGH" if "env" in name or "heapdump" in name or "nacos" in name or "gateway" in name or "jolokia" in name else "MEDIUM",
            })

    # Safe Shiro rememberMe=deleteMe configuration signal
    dummy_cookie = "rememberMe=" + base64.b64encode(b"artex-shiro-probe-16").decode("ascii")
    _, sc, _ = _probe_request(base + "/", method="GET", headers={"Cookie": dummy_cookie})
    if "rememberme=deleteme" in sc.lower():
        findings.append({"check": "shiro_rememberme_enabled", "url": base + "/", "severity": "INFO", "detail": "Set-Cookie rememberMe=deleteMe observed"})

    # Safe Fastjson/Jackson polymorphic @type error oracle probe (harmless non-existent class)
    fj_payload = json.dumps({"@type": "java.lang.AutoCloseable", "artex_probe": 1}).encode("utf-8")
    f_status, _, f_body = _probe_request(base + "/", method="POST", headers={"Content-Type": "application/json"}, body=fj_payload)
    low_b = f_body.lower()
    if f_status > 0 and any(tok in low_b for tok in ("fastjson", "autotype is not support", "com.alibaba.fastjson", "invalidtypeidexception", "com.fasterxml.jackson.databind")):
        findings.append({
            "check": "json_polymorphic_deser_oracle",
            "url": base + "/",
            "status": f_status,
            "severity": "MEDIUM",
            "detail": f_body[:240],
        })

    # Optional non-destructive Log4j2 JNDI OAST canary (strictly requires explicit authorized oob_domain)
    if oob_domain:
        canary = "${jndi:dns://" + oob_domain.strip() + "/artex-log4j-canary}"
        _probe_request(base + "/", method="GET", headers={"X-Api-Version": canary, "Referer": canary, "User-Agent": canary})
        findings.append({
            "check": "log4j_jndi_canary_dispatched",
            "url": base + "/",
            "oob_domain": oob_domain.strip(),
            "severity": "INFO",
        })
    return findings


def probe_redis_unauth(host: str, port: int = 6379) -> dict:
    if not host or not _host_allowed(host):
        return {"port": port, "service": "redis", "skipped": True, "reason": "host disallowed or empty"}
    try:
        with socket.create_connection((host, port), timeout=3.0) as s:
            s.sendall(b"*1\r\n$4\r\nPING\r\n")
            data = s.recv(512).decode("utf-8", errors="replace")
            if "+PONG" in data:
                return {"port": port, "service": "redis", "unauth_pong": True, "severity": "CRITICAL"}
            return {"port": port, "service": "redis", "unauth_pong": False, "reply": data[:80]}
    except Exception as e:
        return {"port": port, "service": "redis", "reachable": False, "error": str(e)}


def probe_amqp_unauth(host: str, port: int = 5672) -> dict:
    """Send AMQP 0-9-1 protocol header to detect RabbitMQ/AMQP service banner and SASL mechanisms."""
    if not host or not _host_allowed(host):
        return {"port": port, "service": "amqp", "skipped": True, "reason": "host disallowed or empty"}
    try:
        with socket.create_connection((host, port), timeout=3.0) as s:
            s.sendall(b"AMQP\x00\x00\x09\x01")
            data = s.recv(1024)
            txt = data.decode("latin-1", errors="replace")
            if data.startswith(b"AMQP") or "RabbitMQ" in txt or "Connection.Start" in txt or len(data) > 12:
                return {"port": port, "service": "amqp", "reachable": True, "banner": txt[:160], "severity": "INFO"}
            return {"port": port, "service": "amqp", "reachable": True, "bytes": len(data)}
    except Exception as e:
        return {"port": port, "service": "amqp", "reachable": False, "error": str(e)}


def main():
    ap = argparse.ArgumentParser(description="ARTEX Java/Middleware & Service Exposure Auditor")
    ap.add_argument("--config-json", default="")
    args = ap.parse_args()
    cfg = json.loads(args.config_json) if args.config_json else json.loads(open(0, encoding="utf-8").read() or "{}")

    url = str(cfg.get("url") or "").strip()
    host = str(cfg.get("host") or "").strip()
    oob = str(cfg.get("oob_domain") or "").strip()
    res = {
        "status": "completed",
        "http_exposures": probe_http_exposures(url, oob_domain=oob) if url else [],
        "redis_check": probe_redis_unauth(host, int(cfg.get("redis_port") or 6379)) if cfg.get("check_redis") and host else {},
        "amqp_check": probe_amqp_unauth(host, int(cfg.get("amqp_port") or 5672)) if (cfg.get("check_amqp") or cfg.get("check_redis")) and host else {},
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
