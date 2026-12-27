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
import random
import re
import socket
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


def default_user_agent() -> str:
    ua = (os.environ.get("ARTEX_OPSEC_USER_AGENT") or "").strip()
    return ua if ua else DEFAULT_OPSEC_USER_AGENT


def stealth_config() -> dict:
    mode = (os.environ.get("ARTEX_STEALTH_MODE") or "off").strip().lower()
    def _int_env(k: str, dflt: int) -> int:
        try:
            return int(os.environ.get(k) or dflt)
        except Exception:
            return dflt
    def _float_env(k: str, dflt: float) -> float:
        try:
            return float(os.environ.get(k) or dflt)
        except Exception:
            return dflt
    return {
        "mode": mode,
        "max_concurrent": max(0, _int_env("ARTEX_STEALTH_MAX_CONCURRENT", 0)),
        "max_rps": max(0.0, _float_env("ARTEX_STEALTH_MAX_RPS", 0.0)),
        "jitter_pct": max(0, _int_env("ARTEX_STEALTH_JITTER_PCT", 0)),
        "backoff_min_ms": max(100, _int_env("ARTEX_STEALTH_BACKOFF_MIN_MS", 250)),
        "backoff_max_ms": max(500, _int_env("ARTEX_STEALTH_BACKOFF_MAX_MS", 10000)),
        "ban_guard": (os.environ.get("ARTEX_TARGET_BAN_GUARD") or "1").strip() not in ("0", "false", "False"),
        "aimd_min_rps": max(0.05, _float_env("ARTEX_TARGET_AIMD_MIN_RPS", 0.5)),
        "pause_sec": max(1, _int_env("ARTEX_TARGET_PAUSE_SEC", 15)),
    }


_TARGET_GUARD_LOCK = threading.Lock()
_TARGET_GUARD_STATE: dict[str, dict] = {}


def wait_target_guard(raw_url_or_host: str) -> None:
    cfg = stealth_config()
    host = (urlparse(raw_url_or_host).hostname if "://" in str(raw_url_or_host) else str(raw_url_or_host) or "").strip().lower()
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
    if cfg["max_rps"] > 0:
        min_gap = 1.0 / cfg["max_rps"]
        if cfg["jitter_pct"] > 0:
            j_factor = 1.0 + random.uniform(0.0, cfg["jitter_pct"] / 100.0)
            min_gap *= j_factor
        with _RATE_LOCK:
            global _LAST_REQ_TS
            now = time.monotonic()
            w = min_gap - (now - _LAST_REQ_TS)
            if w > wait_dur:
                wait_dur = w
            _LAST_REQ_TS = max(now, _LAST_REQ_TS + min_gap)
    if wait_dur > 0:
        time.sleep(min(wait_dur, 30.0))


def record_target_guard_signal(raw_url_or_host: str, status_code: int, retry_after_sec: float = 0.0) -> None:
    cfg = stealth_config()
    if not cfg["ban_guard"]:
        return
    host = (urlparse(raw_url_or_host).hostname if "://" in str(raw_url_or_host) else str(raw_url_or_host) or "").strip().lower()
    if not host:
        return
    now = time.monotonic()
    with _TARGET_GUARD_LOCK:
        st = _TARGET_GUARD_STATE.setdefault(host, {"last_ts": 0.0, "aimd_rps": 0.0, "pause_until": 0.0, "signals": 0})
        st["signals"] = st.get("signals", 0) + 1
        cur_rps = st.get("aimd_rps", 0.0)
        new_rps = max(cfg["aimd_min_rps"], (cur_rps / 2.0) if cur_rps > 0 else max(cfg["aimd_min_rps"], 2.0))
        st["aimd_rps"] = new_rps
        if status_code == 429 or retry_after_sec > 0 or st["signals"] >= 3:
            pause = float(retry_after_sec) if retry_after_sec > 0 else float(min(cfg["pause_sec"], 5))
            if st["signals"] >= 5:
                pause = float(cfg["pause_sec"])
            st["pause_until"] = max(st.get("pause_until", 0.0), now + min(pause, 30.0))


def record_target_guard_success(raw_url_or_host: str) -> None:
    host = (urlparse(raw_url_or_host).hostname if "://" in str(raw_url_or_host) else str(raw_url_or_host) or "").strip().lower()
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


def _validate_host_resolved_ips(h: str, allow_internal: bool = False, skip_dns: bool = False) -> None:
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
        return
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


_CONC_LOCK = threading.Lock()
_CONC_SEMS: dict[int, threading.Semaphore] = {}


def _env_program_profile() -> dict | None:
    allowed = [x.strip() for x in os.environ.get("ARTEX_PROGRAM_ALLOWED_HOSTS", "").split(",") if x.strip()]
    scope = [x.strip() for x in os.environ.get("ARTEX_PROGRAM_SCOPE", "").split(",") if x.strip()]
    denied = [x.strip() for x in os.environ.get("ARTEX_PROGRAM_DENIED_HOSTS", "").split(",") if x.strip()]
    excluded = [x.strip() for x in os.environ.get("ARTEX_PROGRAM_EXCLUDED", "").split(",") if x.strip()]
    dry = os.environ.get("ARTEX_PROGRAM_DRY_RUN") == "1"
    rps_raw = os.environ.get("ARTEX_PROGRAM_MAX_RPS", "").strip()
    rps = float(rps_raw) if rps_raw else 0.0
    conc_raw = os.environ.get("ARTEX_PROGRAM_MAX_CONCURRENT", "").strip()
    max_conc = int(conc_raw) if conc_raw.isdigit() else 0
    allow_race_raw = os.environ.get("ARTEX_PROGRAM_ALLOW_RACE", "").strip()
    allow_race = None if allow_race_raw == "" else (allow_race_raw != "0" and allow_race_raw.lower() != "false")
    scanners = [x.strip().lower() for x in os.environ.get("ARTEX_PROGRAM_SCANNERS_ALLOWED", "").split(",") if x.strip()]
    handle = os.environ.get("ARTEX_PROGRAM_HANDLE", "").strip()
    platform = os.environ.get("ARTEX_PROGRAM_PLATFORM", "").strip()
    win_start = os.environ.get("ARTEX_PROGRAM_WINDOW_START", "").strip()
    win_end = os.environ.get("ARTEX_PROGRAM_WINDOW_END", "").strip()
    win_tz = os.environ.get("ARTEX_PROGRAM_TIMEZONE", "").strip()
    if (
        not allowed and not scope and not denied and not excluded and not dry and rps <= 0
        and max_conc <= 0 and allow_race is None and not scanners and not handle and not platform
        and not (win_start and win_end)
    ):
        return None
    return {
        "allowed_hosts": allowed, "scope": scope, "denied_hosts": denied, "excluded": excluded,
        "dry_run": dry, "max_rps": rps, "max_concurrent": max_conc,
        "allow_race": allow_race, "scanners_allowed": scanners, "handle": handle, "platform": platform,
        "window_start": win_start, "window_end": win_end, "timezone": win_tz,
    }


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


def _check_time_window(start_hhmm: str, end_hhmm: str, tz_name: str = "") -> None:
    if not start_hhmm or not end_hhmm:
        return
    try:
        sh, sm = (int(x) for x in start_hhmm.split(":", 1))
        eh, em = (int(x) for x in end_hhmm.split(":", 1))
    except Exception:
        return
    import datetime
    now_dt = datetime.datetime.now()
    if tz_name:
        try:
            from zoneinfo import ZoneInfo
            now_dt = datetime.datetime.now(ZoneInfo(tz_name))
        except Exception as exc:
            # Windows without tzdata: support UTC/GMT±N offsets before falling back to UTC.
            m = re.fullmatch(r"(?i)(?:utc|gmt)\s*([+-]\d{1,2})(?::?(\d{2}))?", tz_name.strip())
            if m:
                hrs = int(m.group(1))
                mins = int(m.group(2) or 0) * (-1 if hrs < 0 else 1)
                tz = datetime.timezone(datetime.timedelta(hours=hrs, minutes=mins))
                now_dt = datetime.datetime.now(tz)
            else:
                sys.stderr.write(f"[artex_guard] timezone '{tz_name}' unavailable ({exc}); enforcing window in UTC\n")
                now_dt = datetime.datetime.now(datetime.timezone.utc)
    cur = now_dt.hour * 60 + now_dt.minute
    s_min = sh * 60 + sm
    e_min = eh * 60 + em
    if s_min == e_min:
        return
    allowed = (s_min <= cur < e_min) if s_min < e_min else (cur >= s_min or cur < e_min)
    if not allowed:
        raise ValueError(f"ProgramProfile test window {start_hhmm}-{end_hhmm} ({tz_name or 'local'}) blocks request")


def enforce_program_profile(
    raw_url: str,
    method: str = "GET",
    profile: dict | None = None,
    allowed_schemes: set[str] | None = None,
    allow_internal: bool | None = None,
    skip_dns: bool = False,
    is_race: bool = False,
    scanner_name: str = "",
) -> None:
    global _LAST_REQ_TS
    check_ssrf_url(raw_url, allowed_schemes=allowed_schemes, allow_internal=allow_internal, skip_dns=skip_dns)
    eff_profile = profile if profile is not None else _env_program_profile()
    if not eff_profile:
        return
    if is_race and eff_profile.get("allow_race") is False:
        raise ValueError("ProgramProfile forbids race/concurrency testing (allow_race=false)")
    sc_allowed = [str(s).strip().lower() for s in (eff_profile.get("scanners_allowed") or []) if str(s).strip()]
    if scanner_name and sc_allowed and "*" not in sc_allowed and scanner_name.strip().lower() not in sc_allowed:
        raise ValueError(f"ProgramProfile scanners_allowed {sc_allowed} blocks scanner '{scanner_name}'")
    _check_time_window(str(eff_profile.get("window_start") or ""), str(eff_profile.get("window_end") or ""), str(eff_profile.get("timezone") or ""))
    host = (urlparse(raw_url).hostname or "").lower().rstrip(".")
    host_ip = _parse_noncanonical_ip(host)
    low_url = raw_url.lower()
    if eff_profile.get("dry_run") and method.upper() not in ("GET", "HEAD", "OPTIONS", "TRACE"):
        raise ValueError(f"ProgramProfile dry_run blocks state-changing method {method}")
    for ex in (eff_profile.get("excluded") or []):
        exs = str(ex).strip().lower()
        if not exs:
            continue
        if "/" in exs and host_ip is not None:
            try:
                if host_ip in ipaddress.ip_network(exs, strict=False):
                    raise ValueError(f"ProgramProfile excluded CIDR '{ex}' blocks URL '{raw_url}'")
            except ValueError as ve:
                if "ProgramProfile" in str(ve):
                    raise
        if _host_matches(host, exs) or (len(exs) >= 2 and exs in low_url):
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
    rps = float(eff_profile.get("max_rps") or eff_profile.get("rps") or 0)
    if rps > 0:
        min_gap = 1.0 / rps
        with _RATE_LOCK:
            now = time.monotonic()
            wait = min_gap - (now - _LAST_REQ_TS)
            if wait > 0:
                time.sleep(wait)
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
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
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
):
    target_url = req_or_url.full_url if hasattr(req_or_url, "full_url") else str(req_or_url)
    eff_method = method or (req_or_url.get_method() if hasattr(req_or_url, "get_method") else "GET")
    eff_profile = profile if profile is not None else _env_program_profile()
    eff_proxy = (proxy or "").strip()
    eff_skip_dns = False if skip_dns is None else bool(skip_dns)
    enforce_program_profile(target_url, method=eff_method, profile=eff_profile, allow_internal=allow_internal, skip_dns=eff_skip_dns)
    wait_target_guard(target_url)
    if hasattr(req_or_url, "has_header") and hasattr(req_or_url, "add_header"):
        if not req_or_url.has_header("User-Agent"):
            req_or_url.add_header("User-Agent", default_user_agent())
        acc_lang = (os.environ.get("ARTEX_OPSEC_ACCEPT_LANGUAGE") or "").strip()
        if acc_lang and not req_or_url.has_header("Accept-Language"):
            req_or_url.add_header("Accept-Language", acc_lang)
    if eff_profile and eff_profile.get("handle") and hasattr(req_or_url, "add_header"):
        if not req_or_url.has_header("X-bug-bounty") and not req_or_url.has_header("X-Bug-Bounty"):
            req_or_url.add_header("X-Bug-Bounty", str(eff_profile["handle"]))
    handlers = [ScopedRedirectHandler(profile=eff_profile, allow_internal=allow_internal, skip_dns=eff_skip_dns)]
    if eff_proxy:
        handlers.append(urllib.request.ProxyHandler({"http": eff_proxy, "https": eff_proxy}))
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    cfg = stealth_config()
    prof_conc = int((eff_profile or {}).get("max_concurrent") or 0)
    st_conc = int(cfg["max_concurrent"] or 0)
    max_conc = prof_conc if st_conc <= 0 else (st_conc if prof_conc <= 0 else min(prof_conc, st_conc))

    def _do_open():
        try:
            resp = opener.open(req_or_url, timeout=timeout)
            code = getattr(resp, "status", 200) or 200
            if 200 <= code < 300:
                record_target_guard_success(target_url)
            elif code in (403, 406, 429, 503):
                record_target_guard_signal(target_url, code)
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
                record_target_guard_signal(target_url, he.code, ra)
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
    enforce_program_profile(f"{scheme}://{host}:{int(port)}/", method="GET", allowed_schemes={scheme, "tcp", "udp", "ldap", "ldaps", "smb", "http", "https"}, allow_internal=allow_internal)
    return socket.create_connection((host, int(port)), timeout=timeout)


def safe_urlopen(
    req_or_url,
    timeout: float = 20.0,
    allow_internal: bool | None = None,
    context=None,
    method: str = "",
    profile: dict | None = None,
    skip_dns: bool | None = None,
    proxy: str = "",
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
    )
