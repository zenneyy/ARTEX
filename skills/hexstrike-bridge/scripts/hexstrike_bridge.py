#!/usr/bin/env python3
"""Scoped loopback firewall bridge for optional HEXStrike MCP server (:8888)."""

from __future__ import annotations

import ipaddress
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)

from artex_guard import (
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_url as _shared_check_ssrf_url,
    enforce_program_profile as _enforce_program_profile,
)

BLOCKED_ROUTE_PREFIXES = (
    "/api/command",
    "/api/files",
    "/api/python",
    "/api/tools/burpsuite",
    "/api/vuln-intel/threat-feeds",
    "/api/intelligence/zero_day_research",
    "/api/intelligence/dashboard",
    "/api/error-recovery/test",
)

BLOCKED_STUB_TOKENS = frozenset({
    "burpsuite_scan",
    "zero_day_research",
    "vulnerability_intelligence_dashboard",
    "create_scan_summary",
    "test_error_recovery",
    "_find_vulnerabilities_by_pattern",
    "_execute_parallel_step",
    "threat-feeds",
})


def is_loopback_base_url(server_url: str) -> str:
    raw = (server_url or "http://127.0.0.1:8888").strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported scheme for HEXStrike bridge: {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_loopback:
                raise ValueError(f"Non-loopback HEXStrike bridge host rejected: {host}")
        except ValueError:
            raise ValueError(f"Non-loopback HEXStrike bridge host rejected: {host}")
    return raw


ALLOWED_DIAGNOSTIC_ROUTES = frozenset({
    "/health",
    "/api/health",
    "/api/intelligence/technology-detection",
    "/api/intelligence/select-tools",
    "/api/intelligence/optimize-parameters",
    "/api/vuln-intel/cve-monitor",
    "/api/error-handling/classify-error",
})


def validate_bridge_endpoint(endpoint: str) -> str:
    ep = (endpoint or "").strip()
    if not ep:
        raise ValueError("endpoint is required")
    if not ep.startswith("/"):
        ep = "/" + ep
    low = ep.lower()
    for prefix in BLOCKED_ROUTE_PREFIXES:
        if low.startswith(prefix) and not low.startswith("/api/tools/burpsuite-alternative"):
            raise ValueError(f"Blocked dangerous or broken HEXStrike endpoint: {ep}")
    for tok in BLOCKED_STUB_TOKENS:
        if tok in low:
            raise ValueError(f"Blocked simulated stub or broken HEXStrike route token: {tok}")
    if not (low.startswith("/api/tools/") or low in ALLOWED_DIAGNOSTIC_ROUTES):
        raise ValueError(f"Only scoped /api/tools/* or verified diagnostic/health routes allowed, got: {ep}")
    return ep


def _enforce_payload_targets(payload: dict) -> None:
    eff = _guard_allow_internal()
    for k in ("url", "target", "target_url", "domain", "host", "ip"):
        v = payload.get(k)
        if not isinstance(v, str) or not v.strip():
            continue
        target = v.strip()
        if "://" not in target:
            target = "https://" + target
        _enforce_program_profile(target, method="POST", allow_internal=eff, skip_dns=True)
        _shared_check_ssrf_url(target, allow_internal=eff, skip_dns=True)


def call_hexstrike_bridge(endpoint: str, payload: dict | None = None, server_url: str = "http://127.0.0.1:8888", timeout: float = 30.0) -> dict:
    base = is_loopback_base_url(server_url)
    ep = validate_bridge_endpoint(endpoint)
    body_obj = dict(payload or {})
    if body_obj:
        _enforce_payload_targets(body_obj)

    url = f"{base}{ep}"
    is_health = ep.lower() in ("/health", "/api/health")
    data = None if is_health else json.dumps(body_obj).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={} if is_health else {"Content-Type": "application/json"},
        method="GET" if is_health else "POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except Exception:
                parsed = {"raw": raw[:4000]}
            return {"status": "ok", "http_status": resp.status, "endpoint": ep, "result": parsed}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        return {"status": "http_error", "http_status": e.code, "endpoint": ep, "error": raw[:2000]}


def main() -> None:
    import argparse
    p = argparse.ArgumentParser(description="ARTEX Scoped HEXStrike Loopback Bridge")
    p.add_argument("--endpoint", required=True)
    p.add_argument("--server-url", default=os.environ.get("HEXSTRIKE_URL", "http://127.0.0.1:8888"))
    p.add_argument("--payload-json", default="{}")
    args = p.parse_args()
    payload = json.loads(args.payload_json or "{}")
    res = call_hexstrike_bridge(args.endpoint, payload, server_url=args.server_url)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
