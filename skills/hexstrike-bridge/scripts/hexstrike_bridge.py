#!/usr/bin/env python3
"""Scoped loopback firewall bridge for optional HEXStrike MCP server (:8888)."""

from __future__ import annotations

import ipaddress
import json
import os
import posixpath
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
    scale_timeout as _scale_timeout,
    strict_dns_enabled as _strict_dns_enabled,
    truncate_text as _truncate_text,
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
    if parsed.username or parsed.password or parsed.query or parsed.fragment or (parsed.path and parsed.path != "/"):
        raise ValueError(f"Origin-only server_url required for HEXStrike bridge (no path/query/fragment/creds): {server_url!r}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host not in ("127.0.0.1", "localhost", "::1"):
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_loopback:
                raise ValueError(f"Non-loopback HEXStrike bridge host rejected: {host}")
        except ValueError:
            raise ValueError(f"Non-loopback HEXStrike bridge host rejected: {host}")
    return f"{parsed.scheme}://{parsed.netloc}"


ALLOWED_DIAGNOSTIC_ROUTES = frozenset({
    "/health",
    "/api/health",
    "/api/intelligence/technology-detection",
    "/api/intelligence/select-tools",
    "/api/intelligence/optimize-parameters",
    "/api/vuln-intel/cve-monitor",
    "/api/error-handling/classify-error",
})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"HEXStrike bridge redirect blocked (-> {newurl})", headers, fp)


def validate_bridge_endpoint(endpoint: str) -> str:
    ep = (endpoint or "").strip()
    if not ep:
        raise ValueError("endpoint is required")
    if any(ch in ep for ch in ("?", "#", "\\", "\x00", "\r", "\n")):
        raise ValueError(f"Blocked illegal characters/query/fragment in HEXStrike endpoint: {endpoint!r}")
    decoded = ep
    for _ in range(6):
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if "%" in decoded or any(ch in decoded for ch in ("?", "#", "\\", "\x00", "\r", "\n")):
        raise ValueError(f"Blocked illegal/encoded characters in HEXStrike endpoint: {endpoint!r}")
    for seg in decoded.split("/"):
        if seg in ("..", "."):
            raise ValueError(f"Blocked path traversal segment in HEXStrike endpoint: {endpoint!r}")
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    cleaned = posixpath.normpath(decoded)
    if not cleaned.startswith("/") or ".." in cleaned.split("/"):
        raise ValueError(f"Blocked non-canonical HEXStrike endpoint: {endpoint!r}")
    low = cleaned.lower()
    for prefix in BLOCKED_ROUTE_PREFIXES:
        if (low == prefix or low.startswith(prefix + "/")) and not low.startswith("/api/tools/burpsuite-alternative"):
            raise ValueError(f"Blocked dangerous or broken HEXStrike endpoint: {cleaned}")
    for tok in BLOCKED_STUB_TOKENS:
        if tok in low:
            raise ValueError(f"Blocked simulated stub or broken HEXStrike route token: {tok}")
    if not (low.startswith("/api/tools/") or low in ALLOWED_DIAGNOSTIC_ROUTES):
        raise ValueError(f"Only scoped /api/tools/* or verified diagnostic/health routes allowed, got: {cleaned}")
    return cleaned


DRY_RUN_SAFE_SUFFIXES = frozenset({
    "/health",
    "/api/health",
    "/api/intelligence/technology-detection",
    "/api/intelligence/select-tools",
    "/api/intelligence/optimize-parameters",
    "/api/vuln-intel/cve-monitor",
    "/api/error-handling/classify-error",
    "/api/tools/subfinder",
    "/api/tools/amass",
    "/api/tools/assetfinder",
    "/api/tools/waybackurls",
    "/api/tools/gau",
    "/api/tools/dnsenum",
    "/api/tools/fierce",
    "/api/tools/theharvester",
    "/api/tools/whois",
    "/api/tools/dig",
    "/api/tools/checksec",
    "/api/tools/strings",
    "/api/tools/readelf",
    "/api/tools/objdump",
    "/api/tools/exiftool",
    "/api/tools/binwalk",
})

_TARGET_FIELD_KEYS = frozenset({
    "url", "urls", "target", "targets", "target_url", "target_urls",
    "domain", "domains", "host", "hosts", "ip", "ips", "endpoint", "endpoints",
    "rhost", "rhosts", "cidr", "cidrs", "callback", "callbacks", "callback_url",
    "webhook", "webhooks", "webhook_url", "oob_url", "oob",
})


def _collect_payload_targets(obj, key_hint: str = "") -> list[str]:
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_collect_payload_targets(v, str(k)))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_collect_payload_targets(item, key_hint))
    elif isinstance(obj, str):
        s = obj.strip()
        if s and (key_hint.lower() in _TARGET_FIELD_KEYS or s.lower().startswith(("http://", "https://"))):
            out.append(s if "://" in s else "https://" + s)
    return out


def _enforce_payload_targets(payload: dict) -> None:
    eff = _guard_allow_internal()
    has_proxy = bool(os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY"))
    skip_dns = has_proxy and not _strict_dns_enabled()
    for target in _collect_payload_targets(payload):
        raw_check = target
        parsed = urllib.parse.urlparse(target)
        host_part = parsed.hostname or ""
        if "/" in target and not target.lower().startswith(("http://", "https://")):
            try:
                net = ipaddress.ip_network(target.split("://", 1)[-1], strict=False)
                raw_check = f"https://{net.network_address}"
            except ValueError:
                pass
        elif host_part:
            raw_check = target
        _enforce_program_profile(raw_check, method="POST", allow_internal=eff, skip_dns=skip_dns)
        _shared_check_ssrf_url(raw_check, allow_internal=eff, skip_dns=skip_dns)


def call_hexstrike_bridge(endpoint: str, payload: dict | None = None, server_url: str = "http://127.0.0.1:8888", timeout: float | None = None) -> dict:
    base = is_loopback_base_url(server_url)
    ep = validate_bridge_endpoint(endpoint)
    if os.environ.get("ARTEX_PROGRAM_DRY_RUN") == "1" and ep.lower() not in DRY_RUN_SAFE_SUFFIXES:
        raise ValueError(f"Dry-run mode blocks active/mutating HEXStrike endpoint: {ep}")
    body_obj = dict(payload or {})
    if body_obj:
        _enforce_payload_targets(body_obj)

    eff_timeout = _scale_timeout(30.0 if timeout is None else timeout)
    url = f"{base}{ep}"
    is_health = ep.lower() in ("/health", "/api/health")
    data = None if is_health else json.dumps(body_obj).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={} if is_health else {"Content-Type": "application/json"},
        method="GET" if is_health else "POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=eff_timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except Exception:
                parsed = {"raw": _truncate_text(raw, 4000)}
            return {"status": "ok", "http_status": resp.status, "endpoint": ep, "result": parsed}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        return {"status": "http_error", "http_status": e.code, "endpoint": ep, "error": _truncate_text(raw, 2000)}


def main() -> None:
    import argparse
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(description="ARTEX Scoped HEXStrike Loopback Bridge")
    p.add_argument("--endpoint", required=True)
    p.add_argument("--server-url", default=os.environ.get("HEXSTRIKE_URL", "http://127.0.0.1:8888"))
    p.add_argument("--payload-json", default="{}")
    p.add_argument("--timeout", type=float, default=None)
    args = p.parse_args()
    payload = json.loads(args.payload_json or "{}")
    res = call_hexstrike_bridge(args.endpoint, payload, server_url=args.server_url, timeout=args.timeout)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
