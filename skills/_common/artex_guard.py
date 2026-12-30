#!/usr/bin/env python3
"""
skills/_common/artex_guard.py - Universal Outbound Network & ProgramProfile Guardrail
=====================================================================================
Centralized SSRF, DNS-rebinding, RFC1918/IPv4-mapped-IPv6/CGNAT blocking,
redirect validation, and ProgramProfile (dry_run / RPS / host allow-deny) enforcement
shared across all ARTEX Python scanners, fuzzers, and crawlers.
"""

import ipaddress
import json
import os
import random
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

DEFAULT_OPSEC_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_TRUE_SET = {"1", "true", "yes", "on"}
_FALSE_SET = {"0", "false", "no", "off"}

_BLOCK_MARKER_RE = re.compile(
    r"(?i)(?:attention\s+required.*cloudflare|just\s+a\s+moment\.\.\.|cf-ray|"
    r"access\s+denied.*akamai|request\s+blocked|bot\s+detection|"
    r"verify\s+you\s+are\s+human|too\s+many\s+requests|rate[\s_-]*limit(?:ed|ing)?\s+exceeded)"
)
_LOCKOUT_MARKER_RE = re.compile(
    r"(?i)(?:account.{0,12}(?:locked|suspended|disabled)|locked\s+out|"
    r"too\s+many\s+(?:failed\s+)?(?:login\s+)?attempts|exceeded\s+maximum\s+login)"
)
_BLOCK_HEADER_KEYS = ("cf-mitigated", "x-amzn-waf-action", "x-sucuri-block", "x-datadome", "x-waf-event")


def snapshot_env() -> dict[str, str]:
    """Take a single consistent snapshot of process environment variables."""
    return dict(os.environ)


def default_user_agent(env: dict[str, str] | None = None) -> str:
    snap = os.environ if env is None else env
    ua = (snap.get("ARTEX_OPSEC_USER_AGENT") or "").strip()
    return ua if ua else DEFAULT_OPSEC_USER_AGENT


def allow_internal_targets(env: dict[str, str] | None = None) -> bool:
    snap = os.environ if env is None else env
    return (
        (snap.get("ARTEX_ALLOW_INTERNAL_TARGETS") or "").strip().lower() in _TRUE_SET
        or (snap.get("ARTEX_ALLOW_PRIVATE_LAB") or "").strip().lower() in _TRUE_SET
    )


def strict_dns_enabled(env: dict[str, str] | None = None) -> bool:
    snap = os.environ if env is None else env
    return (snap.get("ARTEX_STRICT_DNS") or "").strip().lower() in _TRUE_SET


def insecure_tls_enabled(env: dict[str, str] | None = None) -> bool:
    snap = os.environ if env is None else env
    return (snap.get("ARTEX_INSECURE_TLS") or "").strip().lower() in _TRUE_SET


def timeout_scale(env: dict[str, str] | None = None) -> float:
    snap = os.environ if env is None else env
    raw = (snap.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    if not raw:
        return 1.0
    try:
        return max(0.1, float(raw))
    except Exception:
        return 1.0


def scale_timeout(base_timeout: float, env: dict[str, str] | None = None) -> float:
    return max(0.1, float(base_timeout) * timeout_scale(env))


def resolve_max_workers(default: int = 8, env: dict[str, str] | None = None) -> int:
    snap = os.environ if env is None else env
    raw = (snap.get("ARTEX_MAX_WORKERS") or "").strip()
    if not raw:
        return max(1, int(default))
    try:
        n = int(raw)
        return n if n > 0 else max(1, int(default))
    except Exception:
        return max(1, int(default))


def resolve_truncate_limit(default: int = 4096, env: dict[str, str] | None = None) -> int:
    """Return truncation char limit; 0 explicitly means unlimited."""
    snap = os.environ if env is None else env
    raw = (snap.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return max(0, int(default))
    try:
        return max(0, int(raw))
    except Exception:
        return max(0, int(default))


def truncate_text(text: str, default: int = 4096, env: dict[str, str] | None = None) -> str:
    """Truncate text only when resolve_truncate_limit > 0 (0 = unlimited, never [:0])."""
    if not text:
        return text
    lim = resolve_truncate_limit(default, env)
    if lim <= 0 or len(text) <= lim:
        return text
    return text[:lim]


def resolve_max_js_bytes(default: int = 0, env: dict[str, str] | None = None) -> int:
    """Return max JS bundle byte budget; 0 means unlimited."""
    snap = os.environ if env is None else env
    raw = (snap.get("ARTEX_MAX_JS_BYTES") or "").strip()
    if not raw:
        return max(0, int(default))
    try:
        return max(0, int(raw))
    except Exception:
        return max(0, int(default))


def resolve_crawler_limits(default_pages: int = 50, default_depth: int = 5, env: dict[str, str] | None = None) -> tuple[int, int]:
    snap = os.environ if env is None else env
    pages = default_pages
    depth = default_depth
    raw_p = (snap.get("ARTEX_CRAWLER_MAX_PAGES") or "").strip()
    if raw_p:
        try:
            pages = max(0, int(raw_p))
        except Exception:
            pass
    raw_d = (snap.get("ARTEX_CRAWLER_MAX_DEPTH") or "").strip()
    if raw_d:
        try:
            depth = max(0, int(raw_d))
        except Exception:
            pass
    return pages, depth


def stealth_config(env: dict[str, str] | None = None) -> dict:
    snap = os.environ if env is None else env
    mode = (snap.get("ARTEX_STEALTH_MODE") or "off").strip().lower()

    def _int_env(k: str, dflt: int) -> int:
        try:
            raw = snap.get(k)
            return int(raw) if raw not in (None, "") else dflt
        except Exception:
            return dflt

    def _float_env(k: str, dflt: float) -> float:
        try:
            raw = snap.get(k)
            return float(raw) if raw not in (None, "") else dflt
        except Exception:
            return dflt

    raw_ban = (snap.get("ARTEX_TARGET_BAN_GUARD") or "").strip().lower()
    if raw_ban:
        ban_guard = raw_ban not in _FALSE_SET
    else:
        ban_guard = (mode != "off") and (not allow_internal_targets(snap))
    return {
        "mode": mode,
        "max_concurrent": max(0, _int_env("ARTEX_STEALTH_MAX_CONCURRENT", 0)),
        "max_rps": max(0.0, _float_env("ARTEX_STEALTH_MAX_RPS", 0.0)),
        "jitter_pct": max(0, _int_env("ARTEX_STEALTH_JITTER_PCT", 0)),
        "backoff_min_ms": max(100, _int_env("ARTEX_STEALTH_BACKOFF_MIN_MS", 250)),
        "backoff_max_ms": max(500, _int_env("ARTEX_STEALTH_BACKOFF_MAX_MS", 10000)),
        "ban_guard": ban_guard,
        "aimd_min_rps": max(0.05, _float_env("ARTEX_TARGET_AIMD_MIN_RPS", 0.5)),
        "pause_sec": max(1, _int_env("ARTEX_TARGET_PAUSE_SEC", 15)),
    }


_TARGET_GUARD_LOCK = threading.Lock()
_TARGET_GUARD_STATE: dict[str, dict] = {}
_GUARD_TELEMETRY_EVENTS: list[dict] = []
_HOST_RATE_LOCK = threading.Lock()
_HOST_RATE_BUCKETS: dict[str, float] = {}


def get_guard_telemetry_events() -> list[dict]:
    with _TARGET_GUARD_LOCK:
        return list(_GUARD_TELEMETRY_EVENTS)


def clear_guard_telemetry_events() -> None:
    with _TARGET_GUARD_LOCK:
        _GUARD_TELEMETRY_EVENTS.clear()


def _emit_guard_telemetry(event: dict, env: dict[str, str] | None = None) -> None:
    snap = os.environ if env is None else env
    tele_path = (snap.get("ARTEX_GUARD_TELEMETRY_FILE") or "").strip()
    if not tele_path:
        return
    try:
        with open(tele_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _extract_host_key(raw_url_or_host: str) -> str:
    s = str(raw_url_or_host or "").strip()
    if "://" in s:
        return (urlparse(s).hostname or "").strip().lower()
    return s.strip("[]").lower()


def _reserve_rate_slot(host: str, max_rps: float, jitter_pct: int = 0) -> float:
    """Reserve next per-host timestamp slot; lock-free 0.0ms bypass when unlimited (max_rps <= 0)."""
    if max_rps <= 0.0:
        return 0.0
    min_gap = 1.0 / max_rps
    if jitter_pct > 0:
        min_gap *= 1.0 + random.uniform(0.0, jitter_pct / 100.0)
    bucket_key = host or "__global__"
    with _HOST_RATE_LOCK:
        now = time.monotonic()
        last_ts = _HOST_RATE_BUCKETS.get(bucket_key, 0.0)
        slot_ts = now if (last_ts <= 0.0 or now >= last_ts + min_gap) else (last_ts + min_gap)
        _HOST_RATE_BUCKETS[bucket_key] = slot_ts
        return max(0.0, slot_ts - now)


def wait_target_guard(raw_url_or_host: str, profile: dict | None = None, env: dict[str, str] | None = None) -> None:
    cfg = stealth_config(env)
    prof_rps = 0.0
    if profile:
        try:
            prof_rps = max(0.0, float(profile.get("max_rps") or profile.get("rps") or 0.0))
        except Exception:
            prof_rps = 0.0
    pos_rps = [r for r in (cfg["max_rps"], prof_rps) if r > 0.0]
    eff_rps = min(pos_rps) if pos_rps else 0.0

    # Lock-free fast-path bypass when both ban_guard and rate pacing are disabled
    if not cfg["ban_guard"] and eff_rps <= 0.0:
        return

    host = _extract_host_key(raw_url_or_host)
    wait_dur = 0.0
    if host and cfg["ban_guard"]:
        with _TARGET_GUARD_LOCK:
            st = _TARGET_GUARD_STATE.get(host)
            now = time.monotonic()
            if st:
                if st.get("pause_until", 0.0) > now:
                    wait_dur = max(wait_dur, st["pause_until"] - now)
                aimd_rps = st.get("aimd_rps", 0.0)
                if aimd_rps > 0:
                    min_gap = 1.0 / aimd_rps
                    last_ts = st.get("last_ts", 0.0)
                    if last_ts > 0 and now < last_ts + min_gap:
                        wait_dur = max(wait_dur, (last_ts + min_gap) - now)
                st["last_ts"] = now + wait_dur
            else:
                _TARGET_GUARD_STATE[host] = {"last_ts": now, "aimd_rps": 0.0, "pause_until": 0.0, "signals": 0}
    if eff_rps > 0.0:
        jitter = cfg["jitter_pct"] if cfg["max_rps"] > 0.0 else 0
        w = _reserve_rate_slot(host, eff_rps, jitter_pct=jitter)
        if w > wait_dur:
            wait_dur = w
    if wait_dur > 0:
        time.sleep(min(wait_dur, 30.0))


def _has_block_headers(headers) -> bool:
    if not headers:
        return False
    try:
        for hk in headers.keys():
            if str(hk).lower() in _BLOCK_HEADER_KEYS:
                return True
    except Exception:
        pass
    return False


def record_target_guard_signal(
    raw_url_or_host: str,
    status_code: int,
    retry_after_sec: float = 0.0,
    body: str = "",
    headers=None,
    ban_on_403: bool = False,
    env: dict[str, str] | None = None,
) -> None:
    cfg = stealth_config(env)
    is_lockout = bool(body) and bool(_LOCKOUT_MARKER_RE.search(body))
    has_block_hdr = _has_block_headers(headers)
    has_block_body = bool(body) and bool(_BLOCK_MARKER_RE.search(body))
    is_block = (
        status_code in (423, 429)
        or retry_after_sec > 0
        or has_block_hdr
        or has_block_body
        or is_lockout
        or (ban_on_403 and status_code in (403, 406, 503))
        or (status_code == 403 and (has_block_hdr or has_block_body or is_lockout))
    )
    if not is_block:
        return
    host = _extract_host_key(raw_url_or_host)
    if not host:
        return
    reason = "lockout" if is_lockout else ("rate_limit" if status_code == 429 or retry_after_sec > 0 else "waf_or_block")
    tele_ev = {
        "event": "target_guard_signal",
        "host": host,
        "url": str(raw_url_or_host or ""),
        "status_code": int(status_code or 0),
        "retry_after_sec": float(retry_after_sec or 0.0),
        "lockout": is_lockout,
        "reason": reason,
        "body": (body or "")[:240],
        "ts": time.time(),
    }
    now = time.monotonic()
    with _TARGET_GUARD_LOCK:
        _GUARD_TELEMETRY_EVENTS.append(tele_ev)
        if len(_GUARD_TELEMETRY_EVENTS) > 256:
            del _GUARD_TELEMETRY_EVENTS[:-256]
        if cfg["ban_guard"]:
            st = _TARGET_GUARD_STATE.setdefault(host, {"last_ts": 0.0, "aimd_rps": 0.0, "pause_until": 0.0, "signals": 0})
            st["signals"] = st.get("signals", 0) + 1
            cur_rps = st.get("aimd_rps", 0.0)
            new_rps = max(cfg["aimd_min_rps"], (cur_rps / 2.0) if cur_rps > 0 else max(cfg["aimd_min_rps"], 2.0))
            st["aimd_rps"] = new_rps
            if status_code in (423, 429) or retry_after_sec > 0 or is_lockout or st["signals"] >= 3:
                pause = float(retry_after_sec) if retry_after_sec > 0 else float(min(cfg["pause_sec"], 5))
                if is_lockout or st["signals"] >= 5:
                    pause = float(cfg["pause_sec"])
                st["pause_until"] = max(st.get("pause_until", 0.0), now + min(pause, 30.0))
    _emit_guard_telemetry(tele_ev, env)


def record_target_guard_success(raw_url_or_host: str) -> None:
    host = _extract_host_key(raw_url_or_host)
    if not host:
        return
    with _TARGET_GUARD_LOCK:
        st = _TARGET_GUARD_STATE.get(host)
        if not st:
            return
        st["signals"] = max(0, st.get("signals", 0) - 1)
        if st.get("aimd_rps", 0.0) > 0:
            st["aimd_rps"] = st["aimd_rps"] + 0.5
            if st["aimd_rps"] >= 10.0 and st["signals"] == 0:
                st["aimd_rps"] = 0.0


_ALLOWED_SCHEMES = {"http", "https", "ws", "wss", "ldap", "ldaps", "smb", "tcp", "udp"}
_META_HOSTS = {"metadata.google.internal", "metadata", "metadata.azure.internal"}
_META_NET = ipaddress.IPv4Network("169.254.0.0/16")

_DNS_CACHE_TTL = 30.0
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: dict[str, tuple[float, list]] = {}


def _cached_getaddrinfo(host: str) -> list:
    now = time.monotonic()
    with _DNS_CACHE_LOCK:
        ent = _DNS_CACHE.get(host)
        if ent is not None and now < ent[0]:
            return ent[1]
    infos = socket.getaddrinfo(host, None)
    with _DNS_CACHE_LOCK:
        if len(_DNS_CACHE) >= 2048:
            expired = [k for k, (exp, _) in _DNS_CACHE.items() if now >= exp]
            for k in expired:
                del _DNS_CACHE[k]
            if len(_DNS_CACHE) >= 2048:
                _DNS_CACHE.clear()
        _DNS_CACHE[host] = (now + _DNS_CACHE_TTL, infos)
    return infos


_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")


def _unwrap_embedded_v4(ip_obj):
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped:
            return ip_obj.ipv4_mapped
        if ip_obj.sixtofour:
            return ip_obj.sixtofour
        if ip_obj.teredo:
            return ip_obj.teredo[1]
        if ip_obj in _NAT64_NET:
            return ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
    return ip_obj


def _is_always_blocked_ip(ip_obj) -> bool:
    ip_obj = _unwrap_embedded_v4(ip_obj)
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if str(ip_obj).lower() == "fd00:ec2::254":
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _META_NET or str(ip_obj) == "100.100.100.200"):
        return True
    return False


_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def is_disallowed_ip(ip_obj) -> bool:
    """Return True if ip_obj is non-public (private, loopback, link-local, multicast, reserved, or CGNAT)."""
    ip_obj = _unwrap_embedded_v4(ip_obj)
    if _is_always_blocked_ip(ip_obj):
        return True
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    return False


def _parse_int_ip_part(tok: str) -> int:
    if re.fullmatch(r"0x[0-9a-f]+", tok, re.I):
        return int(tok, 16)
    if len(tok) > 1 and tok.startswith("0") and re.fullmatch(r"0[0-7]+", tok):
        return int(tok, 8)
    return int(tok, 10)


def _parse_noncanonical_ip(h: str):
    """Parse canonical IPs plus decimal/hex/octal/shorthand IPv4 literals even when skip_dns=True."""
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    try:
        # Pure integer, 0x... hex, or 0... octal dword IPv4
        if re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)", h, re.I):
            val = _parse_int_ip_part(h)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        # Dotted octal/hex/short IPv4 (e.g. 127.1, 0177.0.0.1, 0x7f.0.0.1)
        parts = h.split(".")
        if 2 <= len(parts) <= 4 and all(re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)", p, re.I) for p in parts):
            nums = [_parse_int_ip_part(p) for p in parts]
            if len(nums) == 2 and nums[0] <= 255 and nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            if len(nums) == 3 and nums[0] <= 255 and nums[1] <= 255 and nums[2] <= 0xFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
            if len(nums) == 4 and all(n <= 255 for n in nums):
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
    except Exception:
        pass
    return None


def _validate_host_resolved_ips(
    h: str,
    allow_internal: bool = False,
    skip_dns: bool = False,
    env: dict[str, str] | None = None,
) -> list:
    h = h.rstrip(".")
    if not h:
        raise ValueError("SSRF Guard: empty target hostname")
    if h in _META_HOSTS:
        raise ValueError(f"SSRF Guard: blocked metadata host '{h}'")
    if h in ("localhost", "ip6-localhost") and not allow_internal:
        raise ValueError(f"SSRF Guard: blocked internal host '{h}'")
    ip = _parse_noncanonical_ip(h)
    if ip is not None:
        if _is_always_blocked_ip(ip) or (not allow_internal and is_disallowed_ip(ip)):
            raise ValueError(f"SSRF Guard: blocked non-public IP '{ip}'")
        return [ip]
    if skip_dns:
        return []
    try:
        infos = _cached_getaddrinfo(h)
    except OSError as exc:
        if strict_dns_enabled(env):
            raise ValueError(f"SSRF Guard: DNS resolution failed for '{h}': {exc}") from exc
        return []
    resolved: list = []
    for info in infos:
        try:
            rip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            continue
        if _is_always_blocked_ip(rip) or (not allow_internal and is_disallowed_ip(rip)):
            raise ValueError(f"SSRF Guard: '{h}' resolved to disallowed IP '{rip}'")
        resolved.append(rip)
    return resolved


def check_ssrf_host(
    host: str,
    allow_internal: bool | None = None,
    skip_dns: bool = False,
    env: dict[str, str] | None = None,
) -> list:
    h = (host or "").strip().strip("[]").split("%")[0].lower()
    use_internal = allow_internal_targets(env) if allow_internal is None else bool(allow_internal)
    return _validate_host_resolved_ips(h, allow_internal=use_internal, skip_dns=skip_dns, env=env)


def check_ssrf_url(
    raw_url: str,
    allowed_schemes: set[str] | None = None,
    allow_internal: bool | None = None,
    skip_dns: bool = False,
    env: dict[str, str] | None = None,
) -> str:
    parsed = urlparse((raw_url or "").strip())
    schemes = allowed_schemes or {"http", "https"}
    if parsed.scheme.lower() not in schemes:
        raise ValueError(f"SSRF Guard: scheme '{parsed.scheme}' not permitted")
    if not parsed.hostname:
        raise ValueError(f"SSRF Guard: missing host in URL '{raw_url}'")
    check_ssrf_host(parsed.hostname, allow_internal=allow_internal, skip_dns=skip_dns, env=env)
    return raw_url


_CONC_LOCK = threading.Lock()
_CONC_SEMS: dict[int, threading.Semaphore] = {}
_PROFILE_CACHE_LOCK = threading.Lock()
_PROFILE_CACHE_KEY: tuple | None = None
_PROFILE_CACHE_VAL: dict | None = None
_PROFILE_ENV_KEYS = (
    "ARTEX_PROGRAM_ALLOWED_HOSTS",
    "ARTEX_PROGRAM_SCOPE",
    "ARTEX_PROGRAM_DENIED_HOSTS",
    "ARTEX_PROGRAM_EXCLUDED",
    "ARTEX_PROGRAM_IN_SCOPE_PORTS",
    "ARTEX_PROGRAM_IN_SCOPE_CIDRS",
    "ARTEX_PROGRAM_DRY_RUN",
    "ARTEX_PROGRAM_MAX_RPS",
    "ARTEX_PROGRAM_MAX_CONCURRENT",
    "ARTEX_PROGRAM_ALLOW_RACE",
    "ARTEX_PROGRAM_SCANNERS_ALLOWED",
    "ARTEX_PROGRAM_HANDLE",
    "ARTEX_PROGRAM_PLATFORM",
    "ARTEX_PROGRAM_WINDOW_START",
    "ARTEX_PROGRAM_WINDOW_END",
    "ARTEX_PROGRAM_TIMEZONE",
    "ARTEX_PROGRAM_PROFILE_JSON",
)


def _env_program_profile(env: dict[str, str] | None = None) -> dict | None:
    global _PROFILE_CACHE_KEY, _PROFILE_CACHE_VAL
    snap = os.environ if env is None else env
    cache_key = tuple(snap.get(k, "") for k in _PROFILE_ENV_KEYS)
    with _PROFILE_CACHE_LOCK:
        if _PROFILE_CACHE_KEY == cache_key:
            return _PROFILE_CACHE_VAL

    prof_json = (snap.get("ARTEX_PROGRAM_PROFILE_JSON") or "").strip()
    base_json: dict = {}
    if prof_json:
        try:
            loaded = json.loads(prof_json)
            if isinstance(loaded, dict):
                base_json = loaded
        except Exception:
            base_json = {}

    allowed = [x.strip() for x in (snap.get("ARTEX_PROGRAM_ALLOWED_HOSTS") or "").split(",") if x.strip()]
    if not allowed and isinstance(base_json.get("in_scope"), list):
        allowed = [str(x).strip() for x in base_json["in_scope"] if str(x).strip()]
    scope = [x.strip() for x in (snap.get("ARTEX_PROGRAM_SCOPE") or "").split(",") if x.strip()]
    denied = [x.strip() for x in (snap.get("ARTEX_PROGRAM_DENIED_HOSTS") or "").split(",") if x.strip()]
    if not denied and isinstance(base_json.get("out_of_scope"), list):
        denied = [str(x).strip() for x in base_json["out_of_scope"] if str(x).strip()]
    excluded = [x.strip() for x in (snap.get("ARTEX_PROGRAM_EXCLUDED") or "").split(",") if x.strip()]
    if not excluded and isinstance(base_json.get("excluded"), list):
        excluded = [str(x).strip() for x in base_json["excluded"] if str(x).strip()]

    in_scope_ports: list[int] = []
    raw_ports = (snap.get("ARTEX_PROGRAM_IN_SCOPE_PORTS") or "").strip()
    port_items = [x.strip() for x in raw_ports.split(",") if x.strip()] if raw_ports else (base_json.get("in_scope_ports") or [])
    for p_item in port_items:
        try:
            pi = int(p_item)
            if 1 <= pi <= 65535 and pi not in in_scope_ports:
                in_scope_ports.append(pi)
        except Exception:
            pass

    in_scope_cidrs = [x.strip() for x in (snap.get("ARTEX_PROGRAM_IN_SCOPE_CIDRS") or "").split(",") if x.strip()]
    if not in_scope_cidrs and isinstance(base_json.get("in_scope_cidrs"), list):
        in_scope_cidrs = [str(x).strip() for x in base_json["in_scope_cidrs"] if str(x).strip()]

    dry = (snap.get("ARTEX_PROGRAM_DRY_RUN") == "1") or bool(base_json.get("dry_run"))
    rps_raw = (snap.get("ARTEX_PROGRAM_MAX_RPS") or "").strip()
    try:
        rps = float(rps_raw) if rps_raw else float(base_json.get("rps") or 0.0)
    except Exception:
        rps = 0.0
    conc_raw = (snap.get("ARTEX_PROGRAM_MAX_CONCURRENT") or "").strip()
    try:
        max_conc = int(conc_raw) if conc_raw.isdigit() else int(base_json.get("max_concurrent") or 0)
    except Exception:
        max_conc = 0
    allow_race_raw = (snap.get("ARTEX_PROGRAM_ALLOW_RACE") or "").strip()
    if allow_race_raw != "":
        allow_race = allow_race_raw != "0" and allow_race_raw.lower() != "false"
    elif "allow_race" in base_json:
        allow_race = bool(base_json.get("allow_race"))
    else:
        allow_race = None
    scanners = [x.strip().lower() for x in (snap.get("ARTEX_PROGRAM_SCANNERS_ALLOWED") or "").split(",") if x.strip()]
    if not scanners and isinstance(base_json.get("scanners_allowed"), list):
        scanners = [str(x).strip().lower() for x in base_json["scanners_allowed"] if str(x).strip()]
    handle = (snap.get("ARTEX_PROGRAM_HANDLE") or str(base_json.get("handle") or "")).strip()
    platform = (snap.get("ARTEX_PROGRAM_PLATFORM") or str(base_json.get("platform") or "")).strip()
    win_start = (snap.get("ARTEX_PROGRAM_WINDOW_START") or str(base_json.get("window_start") or "")).strip()
    win_end = (snap.get("ARTEX_PROGRAM_WINDOW_END") or str(base_json.get("window_end") or "")).strip()
    win_tz = (snap.get("ARTEX_PROGRAM_TIMEZONE") or str(base_json.get("timezone") or "")).strip()

    if (
        not allowed and not scope and not denied and not excluded
        and not in_scope_ports and not in_scope_cidrs
        and not dry and rps <= 0 and max_conc <= 0 and allow_race is None
        and not scanners and not handle and not platform and not win_start and not win_end
    ):
        prof = None
    else:
        prof = {
            "allowed_hosts": allowed,
            "scope": scope,
            "denied_hosts": denied,
            "excluded": excluded,
            "in_scope_ports": in_scope_ports,
            "in_scope_cidrs": in_scope_cidrs,
            "dry_run": dry,
            "max_rps": rps,
            "max_concurrent": max_conc,
            "allow_race": allow_race,
            "scanners_allowed": scanners,
            "handle": handle,
            "platform": platform,
            "window_start": win_start,
            "window_end": win_end,
            "timezone": win_tz,
        }
    with _PROFILE_CACHE_LOCK:
        _PROFILE_CACHE_KEY = cache_key
        _PROFILE_CACHE_VAL = prof
    return prof


def _host_matches(host: str, pattern: str) -> bool:
    p = str(pattern or "").strip().lower().rstrip(".")
    if not p:
        return False
    h = (host or "").strip().lower().rstrip(".")
    if p == "*":
        return True
    if p.startswith("*."):
        return h.endswith(p[1:])
    return h == p


_HHMM_RE = re.compile(r"^\s*(\d{1,2}):(\d{2})\s*$")


def _check_time_window(start_hhmm: str, end_hhmm: str, tz_name: str = "") -> None:
    s_raw = (start_hhmm or "").strip()
    e_raw = (end_hhmm or "").strip()
    if not s_raw and not e_raw:
        return
    if not s_raw or not e_raw:
        raise ValueError(f"ProgramProfile incomplete test window ({s_raw!r}-{e_raw!r}); failing closed")
    ms = _HHMM_RE.match(s_raw)
    me = _HHMM_RE.match(e_raw)
    if not ms or not me:
        raise ValueError(f"ProgramProfile invalid test window '{s_raw}-{e_raw}'; failing closed")
    sh, sm = int(ms.group(1)), int(ms.group(2))
    eh, em = int(me.group(1)), int(me.group(2))
    if not (0 <= sh <= 23 and 0 <= sm <= 59 and 0 <= eh <= 23 and 0 <= em <= 59):
        raise ValueError(f"ProgramProfile out-of-range test window '{s_raw}-{e_raw}'; failing closed")
    import datetime
    tz_clean = (tz_name or "").strip()
    if not tz_clean:
        now_dt = datetime.datetime.now()
    elif tz_clean.upper() in ("UTC", "GMT", "Z", "ETC/UTC", "ETC/GMT"):
        now_dt = datetime.datetime.now(datetime.timezone.utc)
    else:
        try:
            from zoneinfo import ZoneInfo
            now_dt = datetime.datetime.now(ZoneInfo(tz_clean))
        except Exception as exc:
            m = re.fullmatch(r"(?i)(?:utc|gmt)\s*([+-]\d{1,2})(?::?(\d{2}))?", tz_clean)
            if m:
                hrs = int(m.group(1))
                mins = int(m.group(2) or 0) * (-1 if hrs < 0 else 1)
                if not (-23 <= hrs <= 23 and -59 <= mins <= 59):
                    raise ValueError(f"ProgramProfile invalid UTC offset timezone '{tz_clean}'; failing closed") from exc
                tz = datetime.timezone(datetime.timedelta(hours=hrs, minutes=mins))
                now_dt = datetime.datetime.now(tz)
            else:
                raise ValueError(f"ProgramProfile timezone '{tz_clean}' unavailable ({exc}); failing closed") from exc
    cur = now_dt.hour * 60 + now_dt.minute
    s_min = sh * 60 + sm
    e_min = eh * 60 + em
    if s_min == e_min:
        return
    allowed = (s_min <= cur < e_min) if s_min < e_min else (cur >= s_min or cur < e_min)
    if not allowed:
        raise ValueError(f"ProgramProfile test window {s_raw}-{e_raw} ({tz_clean or 'local'}) blocks request")


def _excluded_path_match(exs: str, url_path: str, url_pq: str) -> bool:
    if exs.startswith("/"):
        if exs.endswith("/"):
            return exs in url_path or url_path == exs.rstrip("/")
        return (
            url_path == exs
            or url_path.startswith(exs + "/")
            or (exs + "/") in url_path
            or url_path.endswith(exs)
        )
    if len(exs) >= 4 and not exs.startswith("*."):
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(exs)}(?![a-z0-9])", url_pq))
    return False


def enforce_program_profile(
    raw_url: str,
    method: str = "GET",
    profile: dict | None = None,
    allowed_schemes: set[str] | None = None,
    allow_internal: bool | None = None,
    skip_dns: bool = False,
    is_race: bool = False,
    scanner_name: str = "",
    apply_rate_limit: bool = True,
    env: dict[str, str] | None = None,
) -> None:
    snap = snapshot_env() if env is None else env
    check_ssrf_url(raw_url, allowed_schemes=allowed_schemes, allow_internal=allow_internal, skip_dns=skip_dns, env=snap)
    eff_profile = profile if profile is not None else _env_program_profile(snap)
    if not eff_profile:
        return
    if is_race and eff_profile.get("allow_race") is False:
        raise ValueError("ProgramProfile forbids race/concurrency testing (allow_race=false)")
    sc_allowed = [str(s).strip().lower() for s in (eff_profile.get("scanners_allowed") or []) if str(s).strip()]
    if scanner_name and sc_allowed and "*" not in sc_allowed and scanner_name.strip().lower() not in sc_allowed:
        raise ValueError(f"ProgramProfile scanners_allowed {sc_allowed} blocks scanner '{scanner_name}'")
    _check_time_window(str(eff_profile.get("window_start") or ""), str(eff_profile.get("window_end") or ""), str(eff_profile.get("timezone") or ""))
    parsed_url = urlparse((raw_url or "").strip())
    scheme = parsed_url.scheme.lower()
    host = (parsed_url.hostname or "").lower().rstrip(".")
    host_ip = _parse_noncanonical_ip(host)
    url_path = (parsed_url.path or "/").lower()
    url_pq = url_path + (("?" + parsed_url.query.lower()) if parsed_url.query else "")
    if eff_profile.get("dry_run") and method.upper() not in ("GET", "HEAD", "OPTIONS", "TRACE"):
        raise ValueError(f"ProgramProfile dry_run blocks state-changing method {method}")

    in_scope_ports = eff_profile.get("in_scope_ports") or []
    if in_scope_ports:
        allowed_ports = set()
        for p_val in in_scope_ports:
            try:
                pi = int(p_val)
                if 1 <= pi <= 65535:
                    allowed_ports.add(pi)
            except Exception:
                pass
        if allowed_ports:
            req_port = parsed_url.port
            if req_port is None:
                if scheme in ("https", "wss", "ldaps"):
                    req_port = 443 if scheme in ("https", "wss") else 636
                elif scheme in ("http", "ws"):
                    req_port = 80
            if req_port not in allowed_ports:
                raise ValueError(f"ProgramProfile in_scope_ports {sorted(allowed_ports)} blocks port {req_port}")

    for ex in (eff_profile.get("excluded") or []):
        exs = str(ex).strip().lower()
        if not exs:
            continue
        if "/" in exs and not exs.startswith("/") and host_ip is not None:
            try:
                if host_ip in ipaddress.ip_network(exs, strict=False):
                    raise ValueError(f"ProgramProfile excluded CIDR '{ex}' blocks URL '{raw_url}'")
            except ValueError as ve:
                if "ProgramProfile" in str(ve):
                    raise
        if _host_matches(host, exs) or _excluded_path_match(exs, url_path, url_pq):
            raise ValueError(f"ProgramProfile excluded rule '{ex}' blocks URL '{raw_url}'")

    canon_host = str(host_ip) if host_ip is not None else host
    for denied in (eff_profile.get("denied_hosts") or eff_profile.get("out_of_scope") or []):
        d = str(denied).strip().lower()
        if d and (_host_matches(host, d) or _host_matches(canon_host, d)):
            raise ValueError(f"ProgramProfile denied host '{host}' matching '{d}'")

    scope_list = [str(a).strip().lower() for a in (eff_profile.get("scope") or []) if str(a).strip()]
    allowed = [str(a).strip().lower() for a in (eff_profile.get("allowed_hosts") or eff_profile.get("in_scope") or []) if str(a).strip()]
    eff_allowed = allowed or scope_list
    if eff_allowed and "*" not in eff_allowed:
        if not any(_host_matches(host, a) or _host_matches(canon_host, a) for a in eff_allowed):
            raise ValueError(f"ProgramProfile host '{host}' is not in allowed scope {eff_allowed}")

    raw_cidrs = eff_profile.get("in_scope_cidrs") or []
    if raw_cidrs:
        cidr_nets = []
        for c in raw_cidrs:
            try:
                cidr_nets.append(ipaddress.ip_network(str(c).strip(), strict=False))
            except Exception:
                pass
        if cidr_nets:
            if host_ip is not None:
                if not any(host_ip in net for net in cidr_nets):
                    raise ValueError(f"ProgramProfile in_scope_cidrs blocks IP '{host_ip}'")
            elif not skip_dns:
                resolved_ips: list = []
                try:
                    for info in _cached_getaddrinfo(host):
                        try:
                            resolved_ips.append(ipaddress.ip_address(info[4][0].split("%")[0]))
                        except ValueError:
                            continue
                except OSError:
                    resolved_ips = []
                if resolved_ips:
                    if not all(any(rip in net for net in cidr_nets) for rip in resolved_ips):
                        raise ValueError(f"ProgramProfile in_scope_cidrs blocks resolved IP for '{host}'")
                elif not eff_allowed:
                    raise ValueError(f"ProgramProfile in_scope_cidrs cannot verify unresolved host '{host}'")
            elif not eff_allowed:
                raise ValueError(f"ProgramProfile in_scope_cidrs requires IP or allowed_hosts match for '{host}'")

    if apply_rate_limit:
        rps = float(eff_profile.get("max_rps") or eff_profile.get("rps") or 0)
        if rps > 0:
            wait = _reserve_rate_slot(host, rps)
            if wait > 0:
                time.sleep(min(wait, 30.0))


class ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every HTTP redirect destination against SSRF & internal IP policy."""

    def __init__(
        self,
        profile: dict | None = None,
        allow_internal: bool | None = None,
        skip_dns: bool = False,
        strip_cross_origin_headers: bool | None = None,
    ):
        super().__init__()
        self._profile = profile
        self._allow_internal = allow_internal
        self._skip_dns = bool(skip_dns)
        if strip_cross_origin_headers is None:
            self._strip_cross_origin = (os.environ.get("ARTEX_STRIP_CROSS_ORIGIN_HEADERS") or "").strip().lower() in _TRUE_SET
        else:
            self._strip_cross_origin = bool(strip_cross_origin_headers)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        enforce_program_profile(newurl, method=req.get_method(), profile=self._profile, allow_internal=self._allow_internal, skip_dns=self._skip_dns)
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and self._strip_cross_origin:
            old_p = urlparse(getattr(req, "full_url", "") or "")
            new_p = urlparse(getattr(new_req, "full_url", "") or "")
            cross_origin = (
                old_p.scheme.lower() != new_p.scheme.lower()
                or (old_p.hostname or "").lower() != (new_p.hostname or "").lower()
                or (old_p.port or (443 if old_p.scheme.lower() == "https" else 80))
                != (new_p.port or (443 if new_p.scheme.lower() == "https" else 80))
            )
            if cross_origin:
                for hdr in ("Authorization", "Cookie", "Proxy-Authorization", "X-API-Key", "X-Auth-Token", "X-CSRF-Token", "X-Bug-Bounty"):
                    new_req.remove_header(hdr)
        return new_req


def guarded_urlopen(
    req_or_url,
    timeout: float = 10.0,
    context=None,
    method: str = "",
    profile: dict | None = None,
    allow_internal: bool | None = None,
    skip_dns: bool | None = None,
    proxy: str = "",
    ban_on_403: bool = False,
    strip_cross_origin_headers: bool | None = None,
):
    snap = snapshot_env()
    target_url = req_or_url.full_url if hasattr(req_or_url, "full_url") else str(req_or_url)
    eff_method = method or (req_or_url.get_method() if hasattr(req_or_url, "get_method") else "GET")
    eff_profile = profile if profile is not None else _env_program_profile(snap)
    eff_proxy = (proxy or "").strip()
    eff_skip_dns = False if skip_dns is None else bool(skip_dns)
    eff_timeout = scale_timeout(timeout, snap)
    enforce_program_profile(
        target_url,
        method=eff_method,
        profile=eff_profile,
        allow_internal=allow_internal,
        skip_dns=eff_skip_dns,
        apply_rate_limit=False,
        env=snap,
    )
    wait_target_guard(target_url, profile=eff_profile, env=snap)
    if hasattr(req_or_url, "has_header") and hasattr(req_or_url, "add_header"):
        if not req_or_url.has_header("User-Agent"):
            req_or_url.add_header("User-Agent", default_user_agent(snap))
        acc_lang = (snap.get("ARTEX_OPSEC_ACCEPT_LANGUAGE") or "").strip()
        if acc_lang and not req_or_url.has_header("Accept-Language"):
            req_or_url.add_header("Accept-Language", acc_lang)
    if eff_profile and eff_profile.get("handle") and hasattr(req_or_url, "add_header"):
        if not req_or_url.has_header("X-bug-bounty") and not req_or_url.has_header("X-Bug-Bounty"):
            req_or_url.add_header("X-Bug-Bounty", str(eff_profile["handle"]))
    handlers = [
        ScopedRedirectHandler(
            profile=eff_profile,
            allow_internal=allow_internal,
            skip_dns=eff_skip_dns,
            strip_cross_origin_headers=strip_cross_origin_headers,
        )
    ]
    if eff_proxy:
        handlers.append(urllib.request.ProxyHandler({"http": eff_proxy, "https": eff_proxy}))
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    elif insecure_tls_enabled(snap):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    cfg = stealth_config(snap)
    prof_conc = int((eff_profile or {}).get("max_concurrent") or 0)
    st_conc = int(cfg["max_concurrent"] or 0)
    max_conc = prof_conc if st_conc <= 0 else (st_conc if prof_conc <= 0 else min(prof_conc, st_conc))

    def _do_open():
        try:
            resp = opener.open(req_or_url, timeout=eff_timeout)
            code = getattr(resp, "status", 200) or 200
            if 200 <= code < 300:
                record_target_guard_success(target_url)
            elif code in (403, 406, 429, 503):
                record_target_guard_signal(target_url, code, headers=getattr(resp, "headers", None), ban_on_403=ban_on_403, env=snap)
            return resp
        except urllib.error.HTTPError as he:
            if he.code in (403, 406, 429, 503):
                ra = 0.0
                try:
                    ra_raw = (he.headers.get("Retry-After") or "").strip() if he.headers else ""
                    if ra_raw.isdigit():
                        ra = float(ra_raw)
                except Exception:
                    pass
                record_target_guard_signal(target_url, he.code, ra, headers=getattr(he, "headers", None), ban_on_403=ban_on_403, env=snap)
            raise

    if max_conc > 0:
        with _CONC_LOCK:
            sem = _CONC_SEMS.get(max_conc)
            if sem is None:
                sem = threading.Semaphore(max_conc)
                _CONC_SEMS[max_conc] = sem
        with sem:
            return _do_open()
    return _do_open()


def guarded_create_connection(host: str, port: int, timeout: float = 5.0, scheme: str = "tcp", allow_internal: bool | None = None):
    snap = snapshot_env()
    enforce_program_profile(f"{scheme}://{host}:{int(port)}/", method="GET", allowed_schemes={scheme, "tcp", "udp", "ldap", "ldaps", "smb", "http", "https"}, allow_internal=allow_internal, env=snap)
    return socket.create_connection((host, int(port)), timeout=scale_timeout(timeout, snap))


def safe_urlopen(
    req_or_url,
    timeout: float = 20.0,
    allow_internal: bool | None = None,
    context=None,
    method: str = "",
    profile: dict | None = None,
    skip_dns: bool | None = None,
    proxy: str = "",
    ban_on_403: bool = False,
    strip_cross_origin_headers: bool | None = None,
):
    return guarded_urlopen(
        req_or_url,
        timeout=timeout,
        context=context,
        method=method,
        profile=profile,
        allow_internal=allow_internal,
        skip_dns=skip_dns,
        proxy=proxy,
        ban_on_403=ban_on_403,
        strip_cross_origin_headers=strip_cross_origin_headers,
    )
