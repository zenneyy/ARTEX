#!/usr/bin/env python3
"""
business_invariant_fuzzer.py - Authorized API Business Logic & Workflow Invariant Verifier
=========================================================================================
Audits state-machine ordering, numeric boundary enforcement, and concurrent idempotency
invariants against an authorized HTTP API endpoint using semantic body-differential
verification (eliminating 2xx soft-error false positives) and cross-account replay.
"""

import argparse
import copy
import hashlib
import json
import os
import re
import ssl
import sys
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor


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
    check_ssrf_host as _guard_host,
    enforce_program_profile as _enforce_program_profile,
    guarded_urlopen as _guarded_urlopen,
)


NUMERIC_INVARIANTS = [
    ("negative_value", -1),
    ("zero_value", 0),
    ("fractional_truncation", 0.001),
    ("large_overflow_boundary", 999999999),
]

SOFT_REJECT_RE = re.compile(
    r'(?i)\"(?:ok|success|accepted|valid)\"\s*:\s*false|\b(?:invalid|rejected|declined|denied|insufficient|must be positive|cannot be negative|error|bad request|unauthorized)\b'
)


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _int_env(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _read_body_bytes(resp, default_limit: int) -> str:
    lim = _int_env("ARTEX_TRUNCATE_LIMIT", default_limit)
    raw = resp.read() if lim <= 0 else resp.read(lim)
    return raw.decode("utf-8", errors="replace")


def _truncate_text(text: str, default_limit: int) -> str:
    lim = _int_env("ARTEX_TRUNCATE_LIMIT", default_limit)
    if lim <= 0:
        return text
    return text[:lim]


def _ctx(insecure: bool = False) -> ssl.SSLContext:
    c = ssl.create_default_context()
    if insecure or (os.environ.get("ARTEX_INSECURE_TLS") or "").strip() == "1":
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    return c


def _host_allowed(host: str) -> bool:
    try:
        _guard_host(host, allow_internal=_guard_allow_internal())
        return True
    except Exception:
        return False


def _normalize_body_sig(body: str) -> str:
    norm = re.sub(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '<UUID>', body or "")
    norm = re.sub(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?', '<TS>', norm)
    return hashlib.sha256(norm.strip().encode("utf-8", errors="replace")).hexdigest()[:12]


def _is_semantic_accept(resp: dict) -> bool:
    st = int(resp.get("status") or 0)
    if not (200 <= st < 300):
        return False
    body = resp.get("body") or ""
    if SOFT_REJECT_RE.search(body):
        return False
    return True


def _send_json(
    url: str,
    method: str,
    headers: dict,
    body: dict | None,
    timeout: float = 6.0,
    is_race: bool = False,
    insecure: bool = False,
) -> dict:
    allow_internal = _guard_allow_internal()
    try:
        _enforce_program_profile(url, method=method, allow_internal=allow_internal, is_race=is_race)
    except Exception as exc:
        return {"status": 0, "error": f"target blocked by guard: {exc}", "body": ""}
    hdrs = dict(headers or {})
    if body is not None and method in ("POST", "PUT", "PATCH"):
        hdrs.setdefault("Content-Type", "application/json")
        data = json.dumps(body).encode("utf-8")
    else:
        data = None
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    eff_timeout = _scaled_timeout(timeout)
    try:
        with _guarded_urlopen(
            req,
            timeout=eff_timeout,
            context=_ctx(insecure=insecure) if url.startswith("https://") else None,
            method=method,
            allow_internal=allow_internal,
        ) as resp:
            return {"status": resp.status, "body": _read_body_bytes(resp, 16384)}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": _read_body_bytes(e, 8192)}
    except Exception as e:
        return {"status": 0, "error": str(e), "body": ""}


def _run_concurrent_idempotency(
    url: str,
    method: str,
    headers: dict,
    base_body: dict,
    concurrency: int,
    insecure: bool = False,
) -> list[dict]:
    barrier = threading.Barrier(concurrency)

    def _fire(_idx: int) -> dict:
        try:
            barrier.wait(timeout=_scaled_timeout(5.0))
        except Exception:
            pass
        return _send_json(url, method, headers, base_body, is_race=True, insecure=insecure)

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        return list(pool.map(_fire, range(concurrency)))


def run_invariant_suite(cfg: dict) -> dict:
    url = str(cfg.get("url") or "").strip()
    if not url:
        return {"status": "error", "message": "url is required"}
    mode = str(cfg.get("exploitation_mode") or "non_destructive").strip().lower()
    method = str(cfg.get("method") or "POST").upper()
    headers = dict(cfg.get("headers") or {})
    alt_headers = dict(cfg.get("alt_headers") or {})
    base_body = copy.deepcopy(cfg.get("body") if isinstance(cfg.get("body"), dict) else {})
    numeric_fields = list(cfg.get("numeric_fields") or [])
    if not numeric_fields:
        for k, v in base_body.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                numeric_fields.append(k)
    dry_run = bool(cfg.get("dry_run", False)) or mode == "dry_run"
    allow_race = bool(cfg.get("allow_race", False))
    insecure = bool(cfg.get("insecure", False))

    if dry_run:
        return {
            "status": "dry_run_planned",
            "exploitation_mode": mode,
            "planned_numeric_checks": len(numeric_fields) * len(NUMERIC_INVARIANTS),
            "planned_idempotency_check": bool(allow_race and cfg.get("idempotency_probe")),
            "workflow_step_skip_url": str(cfg.get("step_skip_url") or ""),
            "anomalies": [],
            "anomalies_count": 0,
        }

    field_cap = _int_env("ARTEX_TRUNCATE_LIMIT", 12)
    iter_fields = numeric_fields if field_cap <= 0 else numeric_fields[:field_cap]

    # Establish semantic baseline on valid payload before boundary mutations
    baseline_resp = _send_json(url, method, headers, base_body, insecure=insecure) if base_body else {"status": 0, "body": ""}
    baseline_sig = _normalize_body_sig(baseline_resp.get("body", ""))

    anomalies = []
    # 1. Numeric / quantity / amount invariant validation with semantic soft-rejection filtering
    for fld in iter_fields:
        for tag, val in NUMERIC_INVARIANTS:
            mut = copy.deepcopy(base_body)
            mut[fld] = val
            r = _send_json(url, method, headers, mut, insecure=insecure)
            if _is_semantic_accept(r):
                mut_sig = _normalize_body_sig(r.get("body", ""))
                if baseline_resp.get("status", 0) >= 200 and not _is_semantic_accept(baseline_resp) and mut_sig == baseline_sig:
                    continue
                anomalies.append({
                    "type": "numeric_invariant_accepted",
                    "variant": tag,
                    "field": fld,
                    "value": val,
                    "status": r["status"],
                    "body_excerpt": _truncate_text(r.get("body") or "", 240),
                    "severity": "HIGH" if val <= 0 else "MEDIUM",
                })

    # 2. Workflow step-skip check with invalid/empty-state baseline comparison
    skip_url = str(cfg.get("step_skip_url") or "").strip()
    if skip_url:
        r_skip = _send_json(skip_url, method, headers, base_body, insecure=insecure)
        if _is_semantic_accept(r_skip):
            ctrl_body = {"__artex_invalid_step_probe": "__invalid__"} if not base_body else {}
            r_ctrl = _send_json(skip_url, method, headers, ctrl_body, insecure=insecure)
            is_static_catchall = (
                _is_semantic_accept(r_ctrl)
                and _normalize_body_sig(r_ctrl.get("body", "")) == _normalize_body_sig(r_skip.get("body", ""))
                and bool(base_body)
            )
            if not is_static_catchall:
                anomalies.append({
                    "type": "workflow_step_skip_accepted",
                    "url": skip_url,
                    "status": r_skip["status"],
                    "body_excerpt": _truncate_text(r_skip.get("body") or "", 240),
                    "severity": "HIGH",
                })

    # 3. Cross-account resource replay (when alt_headers provided and distinct from primary/unauth)
    verify_url = str(cfg.get("verify_url") or "").strip()
    if alt_headers and alt_headers != headers and (verify_url or url):
        tgt = verify_url or url
        replay_method = "GET" if (verify_url or method == "GET") else method
        replay_body = None if replay_method == "GET" else base_body
        r_owner = _send_json(tgt, replay_method, headers, replay_body, insecure=insecure)
        r_alt = _send_json(tgt, replay_method, alt_headers, replay_body, insecure=insecure)
        if _is_semantic_accept(r_owner) and _is_semantic_accept(r_alt):
            sig_owner = _normalize_body_sig(r_owner.get("body", ""))
            sig_alt = _normalize_body_sig(r_alt.get("body", ""))
            if sig_owner == sig_alt:
                r_unauth = _send_json(tgt, replay_method, {}, replay_body, insecure=insecure)
                sig_unauth = _normalize_body_sig(r_unauth.get("body", ""))
                if not _is_semantic_accept(r_unauth) or sig_unauth != sig_alt:
                    anomalies.append({
                        "type": "cross_account_resource_replay",
                        "url": tgt,
                        "status": r_alt["status"],
                        "severity": "HIGH",
                    })

    # 4. Concurrent replay/idempotency check (strictly gated by allow_race)
    if allow_race and cfg.get("idempotency_probe"):
        max_workers = _int_env("ARTEX_MAX_WORKERS", 8)
        default_conc = 6 if max_workers <= 0 else min(max_workers, 6)
        conc = max(2, int(cfg.get("race_concurrency") or default_conc))
        if max_workers > 0:
            conc = min(conc, max_workers)
        resps = _run_concurrent_idempotency(url, method, headers, base_body, conc, insecure=insecure)
        accepted = [r for r in resps if _is_semantic_accept(r)]
        if len(accepted) >= 2:
            distinct_bodies = len({r.get("body") or "" for r in accepted}) > 1
            distinct_sigs = len({_normalize_body_sig(r.get("body", "")) for r in accepted}) > 1
            has_state_marker = any(
                '"id"' in (r.get("body") or "").lower() or '"order' in (r.get("body") or "").lower()
                for r in accepted
            )
            if distinct_bodies or distinct_sigs or has_state_marker:
                anomalies.append({
                    "type": "missing_idempotency_guard",
                    "url": url,
                    "concurrency": conc,
                    "accepted_count": len(accepted),
                    "status_pair": [accepted[0]["status"], accepted[1]["status"]],
                    "severity": "MEDIUM",
                })

    return {
        "status": "completed",
        "url": url,
        "exploitation_mode": mode,
        "anomalies": anomalies,
        "anomalies_count": len(anomalies),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="ARTEX Business Logic Invariant Verifier")
    ap.add_argument("--config-json", default="")
    ap.add_argument("--url", default="")
    ap.add_argument("--method", default="")
    ap.add_argument("--headers", default="", help="JSON object of primary headers")
    ap.add_argument("--alt-headers", default="", help="JSON object of secondary account headers")
    ap.add_argument("--idempotency-probe", action="store_true")
    ap.add_argument("--allow-race", action="store_true")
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
        if args.headers:
            cfg["headers"] = json.loads(args.headers)
        if args.alt_headers:
            cfg["alt_headers"] = json.loads(args.alt_headers)
    except Exception as exc:
        print(json.dumps({"status": "error", "message": f"invalid JSON input: {exc}"}))
        return 1

    if args.url:
        cfg["url"] = args.url
    if args.method:
        cfg["method"] = args.method
    if args.idempotency_probe:
        cfg["idempotency_probe"] = True
    if args.allow_race:
        cfg["allow_race"] = True
    if args.dry_run:
        cfg["dry_run"] = True
    if args.exploitation_mode:
        cfg["exploitation_mode"] = args.exploitation_mode
    if args.insecure:
        cfg["insecure"] = True

    res = run_invariant_suite(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 1 if res.get("status") == "error" else 0


if __name__ == "__main__":
    raise SystemExit(main())
