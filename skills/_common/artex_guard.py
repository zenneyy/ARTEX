#!/usr/bin/env python3
"""
skills/_common/artex_guard.py - Universal Outbound Network & ProgramProfile Guardrail
=====================================================================================
Centralized SSRF, DNS-rebinding, RFC1918/IPv4-mapped-IPv6/CGNAT blocking,
redirect validation, and ProgramProfile (dry_run / RPS / host allow-deny) enforcement
shared across all ARTEX Python scanners, fuzzers, and crawlers.
"""

import ipaddress
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse


_ALLOWED_SCHEMES = {"http", "https", "ws", "wss", "ldap", "ldaps", "smb", "tcp", "udp"}
_RATE_LOCK = threading.Lock()
_LAST_REQ_TS = 0.0
_META_HOSTS = {"metadata.google.internal", "metadata", "metadata.azure.internal"}
_META_NET = ipaddress.IPv4Network("169.254.0.0/16")


def allow_internal_targets() -> bool:
    return (
        os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS") == "1"
        or os.environ.get("ARTEX_ALLOW_PRIVATE_LAB") == "1"
    )


def strict_dns_enabled() -> bool:
    return os.environ.get("ARTEX_STRICT_DNS") == "1"


def _is_always_blocked_ip(ip_obj) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _META_NET or str(ip_obj) == "100.100.100.200"):
        return True
    return False


def is_disallowed_ip(ip_obj) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    if _is_always_blocked_ip(ip_obj):
        return True
    if ip_obj.is_private or ip_obj.is_loopback or getattr(ip_obj, "is_reserved", False):
        return True
    # Carrier-grade NAT 100.64.0.0/10 and "this" network 0.0.0.0/8
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in ipaddress.IPv4Network("100.64.0.0/10") or ip_obj in ipaddress.IPv4Network("0.0.0.0/8"):
            return True
    return False


def _validate_host_resolved_ips(h: str, allow_internal: bool = False, skip_dns: bool = False) -> None:
    if not h:
        raise ValueError("SSRF Guard: empty target hostname")
    if h in _META_HOSTS:
        raise ValueError(f"SSRF Guard: blocked metadata host '{h}'")
    if h in ("localhost", "ip6-localhost") and not allow_internal:
        raise ValueError(f"SSRF Guard: blocked internal host '{h}'")
    try:
        ip = ipaddress.ip_address(h)
        if _is_always_blocked_ip(ip) or (not allow_internal and is_disallowed_ip(ip)):
            raise ValueError(f"SSRF Guard: blocked non-public IP '{ip}'")
        return
    except ValueError as ve:
        if "SSRF Guard" in str(ve):
            raise
    if skip_dns:
        return
    try:
        infos = socket.getaddrinfo(h, None)
    except OSError as exc:
        if strict_dns_enabled():
            raise ValueError(f"SSRF Guard: DNS resolution failed for '{h}': {exc}") from exc
        return
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            continue
        if _is_always_blocked_ip(ip) or (not allow_internal and is_disallowed_ip(ip)):
            raise ValueError(f"SSRF Guard: '{h}' resolved to disallowed IP '{ip}'")


def check_ssrf_host(host: str, allow_internal: bool | None = None, skip_dns: bool = False) -> None:
    h = (host or "").strip().strip("[]").split("%")[0].lower()
    use_internal = allow_internal_targets() if allow_internal is None else bool(allow_internal)
    _validate_host_resolved_ips(h, allow_internal=use_internal, skip_dns=skip_dns)


def check_ssrf_url(raw_url: str, allowed_schemes: set[str] | None = None, allow_internal: bool | None = None, skip_dns: bool = False) -> str:
    parsed = urlparse((raw_url or "").strip())
    schemes = allowed_schemes or {"http", "https"}
    if parsed.scheme.lower() not in schemes:
        raise ValueError(f"SSRF Guard: scheme '{parsed.scheme}' not permitted")
    if not parsed.hostname:
        raise ValueError(f"SSRF Guard: missing host in URL '{raw_url}'")
    check_ssrf_host(parsed.hostname, allow_internal=allow_internal, skip_dns=skip_dns)
    return raw_url


def _env_program_profile() -> dict | None:
    allowed = [x.strip() for x in os.environ.get("ARTEX_PROGRAM_ALLOWED_HOSTS", "").split(",") if x.strip()]
    denied = [x.strip() for x in os.environ.get("ARTEX_PROGRAM_DENIED_HOSTS", "").split(",") if x.strip()]
    dry = os.environ.get("ARTEX_PROGRAM_DRY_RUN") == "1"
    rps_raw = os.environ.get("ARTEX_PROGRAM_MAX_RPS", "").strip()
    rps = float(rps_raw) if rps_raw else 0.0
    if not allowed and not denied and not dry and rps <= 0:
        return None
    return {"allowed_hosts": allowed, "denied_hosts": denied, "dry_run": dry, "max_rps": rps}


def enforce_program_profile(
    raw_url: str,
    method: str = "GET",
    profile: dict | None = None,
    allowed_schemes: set[str] | None = None,
    allow_internal: bool | None = None,
    skip_dns: bool = False,
) -> None:
    global _LAST_REQ_TS
    check_ssrf_url(raw_url, allowed_schemes=allowed_schemes, allow_internal=allow_internal, skip_dns=skip_dns)
    eff_profile = profile if profile is not None else _env_program_profile()
    if not eff_profile:
        return
    host = (urlparse(raw_url).hostname or "").lower()
    if eff_profile.get("dry_run") and method.upper() not in ("GET", "HEAD", "OPTIONS"):
        raise ValueError(f"ProgramProfile dry_run blocks state-changing method {method}")
    for denied in (eff_profile.get("denied_hosts") or eff_profile.get("out_of_scope") or []):
        d = str(denied).strip().lower()
        if d and (host == d or host.endswith("." + d)):
            raise ValueError(f"ProgramProfile denied host '{host}' matching '{d}'")
    allowed = [str(a).strip().lower() for a in (eff_profile.get("allowed_hosts") or eff_profile.get("in_scope") or []) if str(a).strip()]
    if allowed and "*" not in allowed:
        if not any(host == a or host.endswith("." + a) for a in allowed):
            raise ValueError(f"ProgramProfile host '{host}' is not in allowed scope {allowed}")
    rps = float(eff_profile.get("max_rps") or eff_profile.get("rps") or 0)
    if rps > 0:
        min_gap = 1.0 / rps
        with _RATE_LOCK:
            now = time.monotonic()
            wait = min_gap - (now - _LAST_REQ_TS)
            if wait > 0:
                time.sleep(min(wait, 2.0))
            _LAST_REQ_TS = time.monotonic()


class ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every HTTP redirect destination against SSRF & internal IP policy."""

    def __init__(self, profile: dict | None = None, allow_internal: bool | None = None, skip_dns: bool = False):
        super().__init__()
        self._profile = profile
        self._allow_internal = allow_internal
        self._skip_dns = bool(skip_dns)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        enforce_program_profile(newurl, method=req.get_method(), profile=self._profile, allow_internal=self._allow_internal, skip_dns=self._skip_dns)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def guarded_urlopen(
    req_or_url,
    timeout: float = 10.0,
    context=None,
    method: str = "",
    profile: dict | None = None,
    allow_internal: bool | None = None,
    skip_dns: bool = False,
):
    target_url = req_or_url.full_url if hasattr(req_or_url, "full_url") else str(req_or_url)
    eff_method = method or (req_or_url.get_method() if hasattr(req_or_url, "get_method") else "GET")
    enforce_program_profile(target_url, method=eff_method, profile=profile, allow_internal=allow_internal, skip_dns=skip_dns)
    handlers = [ScopedRedirectHandler(profile=profile, allow_internal=allow_internal, skip_dns=skip_dns)]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(req_or_url, timeout=timeout)


def guarded_create_connection(host: str, port: int, timeout: float = 5.0, scheme: str = "tcp", allow_internal: bool | None = None):
    enforce_program_profile(f"{scheme}://{host}:{int(port)}/", method="GET", allowed_schemes={scheme, "tcp", "udp", "ldap", "ldaps", "smb", "http", "https"}, allow_internal=allow_internal)
    return socket.create_connection((host, int(port)), timeout=timeout)
