#!/usr/bin/env python3
# skills/web-hunter/scripts/auth_matrix.py
# Autonomous Dual-Role & Multi-Role Authorization Matrix Testing Engine
# Targets: Broken Object-Level Authorization (BOLA/IDOR), Broken Function-Level Authorization (BFLA),
# Missing Authentication, and Cross-Tenant Data Leakage.

import argparse
import base64
import difflib
import ipaddress
import json
import os
import random
import re
import shlex
import socket
import ssl
import sys
import threading
import time
import urllib.request
import urllib.error
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_url as _shared_check_ssrf_url,
    enforce_program_profile as _enforce_program_profile,
    scale_timeout as _scale_timeout,
)


def _strip_crlf(val: str) -> str:
    return (val or "").replace("\r", "").replace("\n", "").replace("\x00", "")


def _check_ssrf_url(url: str, method: str = "GET", skip_dns: bool = False):
    _enforce_program_profile(url, method=(method or "GET"), allow_internal=_guard_allow_internal(), skip_dns=skip_dns)
    _shared_check_ssrf_url(url, allow_internal=_guard_allow_internal(), skip_dns=skip_dns)

def substitute_template(url: str, body: str, resources: dict) -> tuple:
    """Substitute template parameters like {user_id}, :user_id, or query params with resource values."""
    sub_url = url
    sub_body = body

    for k, v in (resources or {}).items():
        ks = str(k)
        val_str = _strip_crlf(str(v))
        # Handle {param}
        sub_url = sub_url.replace(f"{{{ks}}}", val_str)
        # Handle :param safely (escaped key & literal lambda replacement so backslashes never break re.sub)
        sub_url = re.sub(rf":{re.escape(ks)}\b", lambda _m, _v=val_str: _v, sub_url)
        # Handle query parameter substitution if key matches
        parsed = urlparse(sub_url)
        if parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            if ks in qs:
                qs[ks] = [val_str]
                new_query = urlencode(qs, doseq=True)
                sub_url = urlunparse(parsed._replace(query=new_query))

        if sub_body and isinstance(sub_body, str):
            sub_body = sub_body.replace(f"{{{ks}}}", val_str)
            sub_body = re.sub(rf":{re.escape(ks)}\b", lambda _m, _v=val_str: _v, sub_body)
            # Try JSON substitution
            try:
                body_json = json.loads(sub_body)
                if isinstance(body_json, dict) and ks in body_json:
                    body_json[ks] = v
                    sub_body = json.dumps(body_json)
            except Exception:
                pass

    return sub_url, sub_body

class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, skip_dns: bool = False):
        super().__init__()
        self.skip_dns = bool(skip_dns)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_ssrf_url(newurl, method=req.get_method(), skip_dns=self.skip_dns)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_LAST_AUTH_MATRIX_REQ_TS = 0.0


def _auth_matrix_stealth_pause():
    global _LAST_AUTH_MATRIX_REQ_TS
    mode = (os.environ.get("ARTEX_STEALTH_MODE") or "off").strip().lower()
    if mode == "off":
        return
    try:
        max_rps = float(os.environ.get("ARTEX_STEALTH_MAX_RPS") or 0.0)
    except Exception:
        max_rps = 0.0
    if max_rps <= 0:
        return
    try:
        jitter_pct = max(0, int(os.environ.get("ARTEX_STEALTH_JITTER_PCT") or 0))
    except Exception:
        jitter_pct = 0
    if _LAST_AUTH_MATRIX_REQ_TS <= 0.0:
        _LAST_AUTH_MATRIX_REQ_TS = time.monotonic()
        return
    base_sleep = 1.0 / max(0.05, max_rps)
    jmult = random.uniform(0.7, 1.0 + max(30, jitter_pct) / 100.0)
    target_interval = min(10.0, base_sleep * jmult)
    now = time.monotonic()
    rem = target_interval - max(0.0, now - _LAST_AUTH_MATRIX_REQ_TS)
    if rem > 0:
        time.sleep(rem)
    _LAST_AUTH_MATRIX_REQ_TS = time.monotonic()


def _auth_matrix_backoff_429(attempt: int, headers=None):
    try:
        bmin = max(250, int(os.environ.get("ARTEX_STEALTH_BACKOFF_MIN_MS") or 1000))
    except Exception:
        bmin = 1000
    try:
        bmax = max(bmin, int(os.environ.get("ARTEX_STEALTH_BACKOFF_MAX_MS") or 15000))
    except Exception:
        bmax = 15000
    delay_ms = min(bmax, bmin * (2 ** max(0, attempt)))
    if headers:
        ra = headers.get("Retry-After") or headers.get("retry-after")
        if ra:
            try:
                delay_ms = max(delay_ms, min(int(float(str(ra).strip()) * 1000), bmax))
            except Exception:
                pass
    time.sleep(min(30.0, (delay_ms * random.uniform(0.85, 1.25)) / 1000.0))


_OPENER_CACHE_LOCK = threading.Lock()
_OPENER_CACHE: dict[tuple[str, bool, bool], urllib.request.OpenerDirector] = {}
_MAX_AUTH_RESP_BYTES = int(os.environ.get("ARTEX_AUTH_MATRIX_MAX_BYTES") or (2 * 1024 * 1024))


def _get_pooled_opener(proxy: str | None, insecure_tls: bool, skip_dns: bool) -> urllib.request.OpenerDirector:
    key = (str(proxy or ""), bool(insecure_tls), bool(skip_dns))
    with _OPENER_CACHE_LOCK:
        cached = _OPENER_CACHE.get(key)
        if cached is not None:
            return cached
        handlers = [_ScopedRedirectHandler(skip_dns=bool(skip_dns))]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        ctx = ssl.create_default_context()
        if insecure_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)
        _OPENER_CACHE[key] = opener
        return opener


def send_http_request(url: str, method: str, headers: dict, body: str = None, 
                      proxy: str = None, timeout: int = 10) -> dict:
    """Send HTTP request with pooled opener, bounded response read, stealth pacing, and 429 retry."""
    _check_ssrf_url(url, method=method, skip_dns=bool(proxy))
    req_headers = {_strip_crlf(str(k)): _strip_crlf(str(v)) for k, v in (headers or {}).items()}
    data_bytes = body.encode("utf-8") if body else None

    # Default User-Agent if none provided
    if "User-Agent" not in req_headers and "user-agent" not in req_headers:
        req_headers["User-Agent"] = os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

    opener = _get_pooled_opener(proxy, os.environ.get("ARTEX_INSECURE_TLS") == "1", bool(proxy))
    eff_timeout = _scale_timeout(timeout)

    try:
        stall_cutoff = max(1, int(os.environ.get("ARTEX_STALL_CUTOFF") or 4))
        raw_rr = os.environ.get("ARTEX_INTRUDER_RATE_RETRIES")
        if raw_rr is not None and raw_rr.strip() == "0":
            max_rate_retries = max(stall_cutoff * 4, 16)
        else:
            max_rate_retries = max(1, int(raw_rr or 4))
    except Exception:
        max_rate_retries = 4
    auth_lockout_guard = (os.environ.get("ARTEX_AUTH_LOCKOUT_GUARD") or "0").strip() == "1"
    lockout_re = re.compile(r"(account.{0,12}(locked|suspended|disabled)|locked\s+out|too\s+many\s+(failed\s+)?(login\s+)?attempts|exceeded\s+maximum\s+login|verify\s+you\s+are\s+human|please\s+complete\s+(the\s+)?captcha)", re.IGNORECASE)

    for attempt in range(1 + max_rate_retries):
        _auth_matrix_stealth_pause()
        req = urllib.request.Request(url, data=data_bytes, headers=req_headers, method=method)
        try:
            with opener.open(req, timeout=eff_timeout) as resp:
                resp_bytes = resp.read(_MAX_AUTH_RESP_BYTES)
                resp_text = resp_bytes.decode("utf-8", errors="replace")
                return {
                    "status_code": resp.status,
                    "reason": resp.reason,
                    "headers": dict(resp.headers),
                    "body": resp_text,
                    "content_length": len(resp_bytes),
                    "auth_lockout_triggered": bool(auth_lockout_guard and lockout_re.search(resp_text)),
                    "error": None
                }
        except urllib.error.HTTPError as e:
            resp_bytes = e.read(_MAX_AUTH_RESP_BYTES)
            resp_text = resp_bytes.decode("utf-8", errors="replace")
            locked = bool(auth_lockout_guard and (e.code == 423 or lockout_re.search(resp_text)))
            if e.code == 429 and not locked and attempt < max_rate_retries:
                _auth_matrix_backoff_429(attempt, getattr(e, "headers", None))
                continue
            return {
                "status_code": e.code,
                "reason": e.reason,
                "headers": dict(e.headers),
                "body": resp_text,
                "content_length": len(resp_bytes),
                "auth_lockout_triggered": locked,
                "error": str(e)
            }
        except Exception as e:
            return {
                "status_code": 0,
                "reason": "Connection Failed",
                "headers": {},
                "body": "",
                "content_length": 0,
                "error": str(e)
            }

ROLE_PRIVILEGE_HIERARCHY = {
    "unauthenticated": 0,
    "anon": 0,
    "guest": 0,
    "user": 1,
    "user_a": 1,
    "user_b": 1,
    "member": 1,
    "staff": 2,
    "moderator": 2,
    "manager": 2,
    "admin": 3,
    "superadmin": 4,
    "root": 4,
}


def get_role_tier(role_name: str, role_cfg: dict | None = None) -> int:
    if isinstance(role_cfg, dict):
        for k in ("tier", "privilege_tier"):
            if isinstance(role_cfg.get(k), (int, float)):
                return int(role_cfg[k])
    low = (role_name or "").strip().lower()
    if low in ROLE_PRIVILEGE_HIERARCHY:
        return ROLE_PRIVILEGE_HIERARCHY[low]
    if "admin" in low or "root" in low:
        return 3
    if "manager" in low or "staff" in low or "mod" in low:
        return 2
    if "anon" in low or "unauth" in low or "guest" in low:
        return 0
    return 1


def _normalize_scalar(v) -> str:
    s = str(v).strip()
    s = re.sub(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '<UUID>', s)
    s = re.sub(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?', '<TS>', s)
    return s


def _flatten_json_paths(obj, prefix: str = "") -> set:
    items = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                items.add((p, type(v).__name__))
                items.update(_flatten_json_paths(v, p))
            else:
                items.add((p, _normalize_scalar(v)))
    elif isinstance(obj, list):
        items.add((f"{prefix}[]_len", str(len(obj))))
        for item in obj[:25]:
            items.update(_flatten_json_paths(item, f"{prefix}[]"))
    return items

def compute_body_similarity(body_a: str, body_b: str) -> float:
    """Compute deep structural and normalized value similarity ratio across nested JSON subtrees and text."""
    if not body_a and not body_b:
        return 1.0
    if not body_a or not body_b:
        return 0.0

    # Deep recursive JSON key-path + normalized value comparison (detects nested PII/BOLA leaks cleanly)
    try:
        json_a = json.loads(body_a)
        json_b = json.loads(body_b)
        if isinstance(json_a, (dict, list)) and isinstance(json_b, (dict, list)):
            paths_a = _flatten_json_paths(json_a)
            paths_b = _flatten_json_paths(json_b)
            if not paths_a and not paths_b:
                return 1.0
            # Do not report identical high similarity when attacker got empty array/object vs populated owner object
            if (json_a and not json_b) or (json_b and not json_a):
                return 0.0
            jaccard = len(paths_a.intersection(paths_b)) / max(1, len(paths_a.union(paths_b)))
            return round(jaccard, 3)
    except Exception:
        pass

    # Fallback to SequenceMatcher on truncated text
    snippet_a = body_a[:2000]
    snippet_b = body_b[:2000]
    return round(difflib.SequenceMatcher(None, snippet_a, snippet_b).ratio(), 3)

_SOFT_REJECT_RE = re.compile(
    r'(?i)("?(?:ok|success|authenticated|authorized)"?\s*:\s*false|<input[^>]+type=["\']?password|\b(?:unauthorized|access\s+denied|forbidden|please\s+log\s*in|authentication\s+required|invalid\s+token)\b)'
)


def _is_soft_rejection(body: str) -> bool:
    txt = (body or "").strip()
    if not txt:
        return True
    if _SOFT_REJECT_RE.search(txt):
        return True
    try:
        j = json.loads(txt)
        if isinstance(j, dict) and j.get("error") and len(j) <= 3:
            return True
    except Exception:
        pass
    return False


def _is_empty_collection(body: str) -> bool:
    txt = (body or "").strip()
    if not txt or txt in ("[]", "{}"):
        return True
    try:
        j = json.loads(txt)
        if j in ([], {}):
            return True
        if isinstance(j, dict):
            non_meta = {k: v for k, v in j.items() if k.lower() not in ("status", "ok", "success", "code", "message", "count", "total")}
            if non_meta and all(v in ([], {}, None, "", 0) for v in non_meta.values()):
                return True
    except Exception:
        pass
    return False


def check_sensitive_data_leak(baseline_resources: dict, test_body: str) -> list:
    """Check if owner's private resource values leaked into attacker's response body."""
    leaked = []
    if not test_body:
        return leaked
    for k, v in baseline_resources.items():
        val_str = str(v)
        if len(val_str) >= 4 and val_str in test_body:
            leaked.append(f"{k}={val_str}")
    return leaked

class AuthMatrixEngine:
    def __init__(self, endpoints: list, roles_config: dict, proxy: str = None, timeout: int = 10):
        self.endpoints = endpoints
        self.roles = roles_config.get("roles", {})
        self.proxy = proxy
        self.timeout = timeout
        self.results = []
        self.findings = []

    def run(self) -> dict:
        # Determine primary owner role (defaults to user_a or first non-admin role)
        owner_role = None
        attacker_roles = []

        if "user_a" in self.roles:
            owner_role = "user_a"
        else:
            for r in self.roles:
                if r != "admin" and r != "unauthenticated":
                    owner_role = r
                    break
        if not owner_role:
            owner_role = list(self.roles.keys())[0] if self.roles else None

        for r in self.roles:
            if r != owner_role:
                attacker_roles.append(r)

        owner_cfg = self.roles.get(owner_role, {})
        owner_headers = owner_cfg.get("headers", {})
        owner_resources = owner_cfg.get("resources", {})

        sys.stderr.write(f"[*] Starting Auth Matrix evaluation. Owner Role: '{owner_role}', Attacker Roles: {attacker_roles}\n")

        for ep in self.endpoints:
            if isinstance(ep, str):
                raw_url, method, raw_body, base_headers = ep.strip(), "GET", None, {}
            else:
                raw_url = ep.get("url", "")
                method = str(ep.get("method") or "GET").upper()
                raw_body = ep.get("body")
                base_headers = ep.get("headers") or {}

            # 1. Resolve baseline owner URL & Body (promote to higher-tier role when default owner is 401/403 on admin route)
            eff_owner_role = owner_role
            eff_owner_cfg = owner_cfg
            eff_owner_resources = owner_resources
            owner_url, owner_body = substitute_template(raw_url, raw_body, eff_owner_resources)
            merged_owner_headers = dict(base_headers)
            merged_owner_headers.update(eff_owner_cfg.get("headers") or {})

            sys.stderr.write(f"[*] Baseline Request: {method} {owner_url} as [{eff_owner_role}]\n")
            baseline_resp = send_http_request(
                owner_url, method, merged_owner_headers, owner_body, 
                proxy=self.proxy, timeout=self.timeout
            )
            if baseline_resp["status_code"] in (401, 403):
                for cand_role in sorted(
                    attacker_roles,
                    key=lambda r: get_role_tier(r, self.roles.get(r)),
                    reverse=True,
                ):
                    cand_cfg = self.roles.get(cand_role) or {}
                    if get_role_tier(cand_role, cand_cfg) <= get_role_tier(eff_owner_role, eff_owner_cfg):
                        continue
                    cand_res = cand_cfg.get("resources") or eff_owner_resources
                    cand_url, cand_body = substitute_template(raw_url, raw_body, cand_res)
                    cand_hdrs = dict(base_headers)
                    cand_hdrs.update(cand_cfg.get("headers") or {})
                    cand_resp = send_http_request(cand_url, method, cand_hdrs, cand_body, proxy=self.proxy, timeout=self.timeout)
                    if cand_resp["status_code"] in (200, 201, 204) and not _is_soft_rejection(cand_resp["body"]):
                        eff_owner_role = cand_role
                        eff_owner_cfg = cand_cfg
                        eff_owner_resources = cand_res
                        owner_url, owner_body = cand_url, cand_body
                        merged_owner_headers = cand_hdrs
                        baseline_resp = cand_resp
                        break

            ep_attacker_roles = [r for r in self.roles if r != eff_owner_role]
            ep_matrix = {
                "endpoint_template": raw_url,
                "method": method,
                "owner_role": eff_owner_role,
                "resolved_owner_url": owner_url,
                "baseline_status": baseline_resp["status_code"],
                "role_evaluations": {}
            }

            # 2. Replay against attacker roles
            for att_role in ep_attacker_roles:
                att_cfg = self.roles.get(att_role) or {}
                att_headers = dict(base_headers)
                att_headers.update(att_cfg.get("headers") or {})

                # IDOR Probe: Attacker requests OWNER's resource URL using ATTACKER credentials!
                sys.stderr.write(f"    [-] Testing against [{att_role}] on {owner_url}...\n")
                att_resp = send_http_request(
                    owner_url, method, att_headers, owner_body,
                    proxy=self.proxy, timeout=self.timeout
                )

                similarity = compute_body_similarity(baseline_resp["body"], att_resp["body"])
                leaks = check_sensitive_data_leak(eff_owner_resources, att_resp["body"])

                # Determine Access Control State
                state = "UNKNOWN"
                severity = "NONE"
                description = ""

                # Enforced responses — distinguish WAF/ACL path/header/JWT/GraphQL differentials before settling on ENFORCED
                if att_resp["status_code"] in [401, 403]:
                    bypassed_diff = False
                    parsed_own = urlparse(owner_url)
                    own_path = parsed_own.path or "/"
                    diff_probes = [
                        ("X-Original-URL", {"X-Original-URL": own_path}, owner_url, method, owner_body),
                        ("X-Rewrite-URL", {"X-Rewrite-URL": own_path}, owner_url, method, owner_body),
                        ("X-Forwarded-For", {"X-Forwarded-For": "127.0.0.1"}, owner_url, method, owner_body),
                        ("X-Custom-IP-Authorization", {"X-Custom-IP-Authorization": "127.0.0.1"}, owner_url, method, owner_body),
                    ]
                    if own_path != "/":
                        alt_u = parsed_own._replace(path=own_path.rstrip("/") + "/..;" + own_path).geturl()
                        diff_probes.append(("path_norm_semicolon", {}, alt_u, method, owner_body))
                        diff_probes.append(("path_trailing_slash", {}, parsed_own._replace(path=own_path.rstrip("/") + "/").geturl(), method, owner_body))
                        diff_probes.append(("path_suffix_json", {}, parsed_own._replace(path=own_path.rstrip("/") + ";.json").geturl(), method, owner_body))
                    if method not in ("GET", "HEAD", "OPTIONS"):
                        diff_probes.append(("method_override_post", {"X-HTTP-Method-Override": method}, owner_url, "POST", owner_body))
                    # JWT alg=none forgery probe if Authorization Bearer JWT present
                    auth_val = merged_owner_headers.get("Authorization") or merged_owner_headers.get("authorization") or ""
                    if auth_val.lower().startswith("bearer ") and auth_val[7:].strip().count(".") == 2:
                        try:
                            jparts = auth_val[7:].strip().split(".")
                            none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode("ascii").rstrip("=")
                            diff_probes.append(("jwt_alg_none", {"Authorization": f"Bearer {none_hdr}.{jparts[1]}."}, owner_url, method, owner_body))
                        except Exception:
                            pass
                    # GraphQL batch/alias RBAC probe if GraphQL endpoint
                    if "graphql" in own_path.lower() and method == "POST":
                        diff_probes.append(("graphql_batch_rbac", {"Content-Type": "application/json"}, owner_url, "POST", '[{"query":"{__typename}"}]'))
                    for pname, extra_h, p_url, p_meth, p_body in diff_probes:
                        probe_hdrs = dict(att_headers)
                        probe_hdrs.update(extra_h)
                        d_resp = send_http_request(p_url, p_meth, probe_hdrs, p_body, proxy=self.proxy, timeout=self.timeout)
                        if d_resp["status_code"] in [200, 201, 204] and not _is_soft_rejection(d_resp["body"]) and not _is_empty_collection(d_resp["body"]):
                            d_sim = compute_body_similarity(baseline_resp["body"], d_resp["body"])
                            d_leaks = check_sensitive_data_leak(eff_owner_resources, d_resp["body"])
                            if d_leaks or d_sim >= 0.70 or baseline_resp["status_code"] in [200, 201, 204]:
                                bypassed_diff = True
                                state = "VULNERABLE_AUTH_BYPASS_DIFFERENTIAL"
                                severity = "CRITICAL"
                                description = (
                                    f"HTTP {att_resp['status_code']} bypassed via differential probe '{pname}' -> HTTP {d_resp['status_code']} "
                                    f"(similarity: {d_sim})."
                                )
                                att_resp = d_resp
                                similarity = d_sim
                                leaks = d_leaks
                                break
                    if not bypassed_diff:
                        state = "ENFORCED"
                        description = (
                            f"Access denied with HTTP {att_resp['status_code']} {att_resp['reason']} "
                            f"(verified across {len(diff_probes)} header/path/method/JWT/GraphQL differential probes)."
                        )
                elif att_resp["status_code"] == 404:
                    state = "RESOURCE_ISOLATED"
                    description = "Resource was not accessible/found under attacker context."
                elif att_resp["status_code"] in [200, 201, 204]:
                    # Filter 2xx soft-rejections and empty placeholder payloads before classifying access flaws
                    if _is_soft_rejection(att_resp["body"]) or _is_empty_collection(att_resp["body"]):
                        state = "ENFORCED_OR_EMPTY"
                        severity = "NONE"
                        description = f"HTTP {att_resp['status_code']} returned soft-rejection or empty collection."
                    else:
                        # Attacker received meaningful success payload: check privilege hierarchy first
                        owner_tier = get_role_tier(eff_owner_role, eff_owner_cfg)
                        att_tier = get_role_tier(att_role, att_cfg)
                        is_parameterized = ("{" in raw_url and "}" in raw_url) or bool(leaks) or method in ("POST", "PUT", "PATCH", "DELETE")
                        if baseline_resp["status_code"] in [200, 201, 204]:
                            if att_role == "unauthenticated" or att_tier == 0:
                                if is_parameterized or similarity < 0.99 or owner_tier >= 2:
                                    state = "VULNERABLE_UNAUTHENTICATED_ACCESS"
                                    severity = "CRITICAL"
                                    description = f"Protected/parameterized endpoint accessible without authentication (HTTP {att_resp['status_code']}, similarity: {similarity})."
                                else:
                                    state = "PUBLIC_ENDPOINT_REVIEW"
                                    severity = "INFO"
                                    description = f"Unparameterized GET returned identical unauthenticated content (HTTP {att_resp['status_code']}); verify if intentionally public."
                            elif att_tier > owner_tier:
                                state = "PRIVILEGE_EXPECTED_ADMIN_ACCESS"
                                severity = "NONE"
                                description = f"Higher-privilege role '{att_role}' (tier {att_tier}) accessed lower-privilege '{eff_owner_role}' (tier {owner_tier}) resource as expected."
                            elif att_tier < owner_tier:
                                if leaks or similarity >= 0.70:
                                    state = "VULNERABLE_VERTICAL_ESCALATION"
                                    severity = "CRITICAL"
                                    description = (
                                        f"Vertical privilege escalation (BFLA): Lower role '{att_role}' (tier {att_tier}) accessed "
                                        f"higher role '{eff_owner_role}' (tier {owner_tier}) resource (similarity: {similarity})."
                                    )
                                else:
                                    state = "POTENTIAL_BYPASS"
                                    severity = "MEDIUM"
                                    description = f"Lower role '{att_role}' received HTTP {att_resp['status_code']} on higher role endpoint (similarity {similarity})."
                            else:
                                if leaks or similarity >= 0.75:
                                    state = "VULNERABLE_IDOR"
                                    severity = "HIGH"
                                    description = (
                                        f"Horizontal privilege escalation (IDOR/BOLA): Attacker '{att_role}' accessed "
                                        f"Owner '{eff_owner_role}' resource with status {att_resp['status_code']} "
                                        f"(similarity: {similarity}, leaked fields: {leaks})."
                                    )
                                else:
                                    state = "POTENTIAL_BYPASS"
                                    severity = "MEDIUM"
                                    description = f"HTTP {att_resp['status_code']} returned but response body differed significantly (similarity {similarity})."
                        elif att_tier < owner_tier:
                            state = "VULNERABLE_VERTICAL_ESCALATION"
                            severity = "CRITICAL"
                            description = f"Lower-privilege role '{att_role}' succeeded ({att_resp['status_code']}) even when '{eff_owner_role}' baseline returned {baseline_resp['status_code']}."
                        else:
                            state = "INCONCLUSIVE"
                            description = f"Attacker returned {att_resp['status_code']} while owner returned {baseline_resp['status_code']}."
                else:
                    state = f"HTTP_{att_resp['status_code']}"
                    description = f"Unexpected status code {att_resp['status_code']}."

                eval_record = {
                    "role": att_role,
                    "status_code": att_resp["status_code"],
                    "similarity": similarity,
                    "leaked_fields": leaks,
                    "access_state": state,
                    "severity": severity,
                    "description": description
                }
                ep_matrix["role_evaluations"][att_role] = eval_record

                # Register finding if vulnerable
                if severity in ["CRITICAL", "HIGH", "MEDIUM"]:
                    finding = {
                        "vulnerability": "Broken Object-Level Authorization (IDOR/BOLA)" if state == "VULNERABLE_IDOR" else "Broken Function-Level Authorization (BFLA)",
                        "severity": severity,
                        "endpoint": raw_url,
                        "resolved_url": owner_url,
                        "method": method,
                        "owner_role": eff_owner_role,
                        "attacker_role": att_role,
                        "status_code": att_resp["status_code"],
                        "description": description,
                        "curl_reproduction": (
                            f"curl -s -X {shlex.quote(method)} {shlex.quote(owner_url)} " +
                            " ".join([f"-H {shlex.quote(f'{_strip_crlf(str(k))}: {_strip_crlf(str(v))}')}" for k, v in att_headers.items()])
                        )
                    }
                    self.findings.append(finding)

            self.results.append(ep_matrix)

        report = {
            "summary": {
                "total_endpoints_evaluated": len(self.endpoints),
                "total_roles_tested": len(self.roles),
                "total_vulnerabilities_found": len(self.findings),
                "critical_bfla_count": sum(1 for f in self.findings if f["severity"] == "CRITICAL"),
                "high_idor_count": sum(1 for f in self.findings if f["severity"] == "HIGH"),
                "medium_count": sum(1 for f in self.findings if f["severity"] == "MEDIUM")
            },
            "findings": self.findings,
            "matrix": self.results
        }
        return report

def main():
    parser = argparse.ArgumentParser(description="ARTEX Autonomous Dual-Role Authorization Matrix Engine")
    parser.add_argument("--endpoints-json", required=True, help="Path to JSON file with endpoints list")
    parser.add_argument("--roles-config", required=True, help="Path to JSON file defining security roles and credentials")
    parser.add_argument("--proxy", default=None, help="Upstream HTTP proxy (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP request timeout in seconds (default: 10)")
    parser.add_argument("--out-json", default="./auth_matrix_report.json", help="Path to save output report JSON")
    parser.add_argument("--allow-private-lab", action="store_true", help="Permit RFC1918/loopback targets when authorized by scope governor")
    parser.add_argument("--strict-dns", action="store_true", help="Fail closed when DNS resolution fails")

    args = parser.parse_args()
    if args.allow_private_lab:
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
    if args.strict_dns:
        os.environ["ARTEX_STRICT_DNS"] = "1"

    # Load endpoints
    with open(args.endpoints_json, "r", encoding="utf-8") as f:
        ep_data = json.load(f)

    # Support raw endpoints array, crawl_manifest.json, or state_graph.json
    endpoints = []
    if isinstance(ep_data, list):
        endpoints = ep_data
    elif isinstance(ep_data, dict):
        for key in ("discovered_endpoints", "api_endpoints", "endpoints", "urls"):
            if ep_data.get(key):
                endpoints = ep_data[key]
                break
        if not endpoints and "discovered_routes" in ep_data:
            endpoints = [
                (r if isinstance(r, dict) else {"method": "GET", "url": str(r)})
                for r in (ep_data.get("discovered_routes") or [])
            ]

    # Load roles
    with open(args.roles_config, "r", encoding="utf-8") as f:
        roles_config = json.load(f)

    engine = AuthMatrixEngine(
        endpoints=endpoints,
        roles_config=roles_config,
        proxy=args.proxy,
        timeout=args.timeout
    )

    report = engine.run()

    out_path = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    sys.stderr.write(f"[+] Auth Matrix evaluation complete. Report written to {out_path}\n")
    print(json.dumps(report["summary"], indent=2))

if __name__ == "__main__":
    main()
