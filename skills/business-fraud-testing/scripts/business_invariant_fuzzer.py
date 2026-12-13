#!/usr/bin/env python3
"""
business_invariant_fuzzer.py - Authorized API Business Logic & Workflow Invariant Verifier
=========================================================================================
Audits state-machine ordering, numeric boundary enforcement, and idempotency invariants
against an authorized HTTP API endpoint using semantic body-differential verification
(eliminating 2xx soft-error false positives) and optional secondary-account replay.
"""

import argparse
import copy
import hashlib
import ipaddress
import json
import os
import re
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
    guarded_urlopen as _guarded_urlopen,
    enforce_program_profile as _enforce_program_profile,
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


def _ctx():
    c = ssl.create_default_context()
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


def _send_json(url: str, method: str, headers: dict, body: dict | None, timeout: float = 6.0) -> dict:
    try:
        _enforce_program_profile(url, method=method, allow_internal=_guard_allow_internal())
    except Exception:
        return {"status": 0, "error": "target blocked by SSRF guard", "body": ""}
    hdrs = dict(headers or {})
    if body is not None and method in ("POST", "PUT", "PATCH"):
        hdrs.setdefault("Content-Type", "application/json")
        data = json.dumps(body).encode("utf-8")
    else:
        data = None
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with _guarded_urlopen(req, timeout=timeout, context=_ctx() if url.startswith("https://") else None, method=method, allow_internal=_guard_allow_internal()) as resp:
            return {"status": resp.status, "body": resp.read(16384).decode("utf-8", errors="replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read(8192).decode("utf-8", errors="replace")}
    except Exception as e:
        return {"status": 0, "error": str(e), "body": ""}


def run_invariant_suite(cfg: dict) -> dict:
    url = str(cfg.get("url") or "").strip()
    if not url:
        return {"status": "error", "message": "url is required"}
    method = str(cfg.get("method") or "POST").upper()
    headers = dict(cfg.get("headers") or {})
    alt_headers = dict(cfg.get("alt_headers") or {})
    base_body = copy.deepcopy(cfg.get("body") if isinstance(cfg.get("body"), dict) else {})
    numeric_fields = list(cfg.get("numeric_fields") or [])
    if not numeric_fields:
        for k, v in base_body.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                numeric_fields.append(k)
    dry_run = bool(cfg.get("dry_run", False))
    allow_race = bool(cfg.get("allow_race", False))

    if dry_run:
        return {
            "status": "dry_run_planned",
            "planned_numeric_checks": len(numeric_fields) * len(NUMERIC_INVARIANTS),
            "planned_idempotency_check": bool(allow_race),
            "workflow_step_skip_url": str(cfg.get("step_skip_url") or ""),
        }

    # Establish semantic baseline on valid payload before boundary mutations
    baseline_resp = _send_json(url, method, headers, base_body) if base_body else {"status": 0, "body": ""}
    baseline_sig = _normalize_body_sig(baseline_resp.get("body", ""))

    anomalies = []
    # 1. Numeric / quantity / amount invariant validation with semantic soft-rejection filtering
    for fld in numeric_fields[:12]:
        for tag, val in NUMERIC_INVARIANTS:
            mut = copy.deepcopy(base_body)
            mut[fld] = val
            r = _send_json(url, method, headers, mut)
            if _is_semantic_accept(r):
                mut_sig = _normalize_body_sig(r.get("body", ""))
                # If baseline failed with 2xx soft rejection, require normalized body difference
                if baseline_resp.get("status", 0) >= 200 and not _is_semantic_accept(baseline_resp) and mut_sig == baseline_sig:
                    continue
                anomalies.append({
                    "type": "numeric_invariant_accepted",
                    "variant": tag,
                    "field": fld,
                    "value": val,
                    "status": r["status"],
                    "body_excerpt": (r.get("body") or "")[:240],
                    "severity": "HIGH" if val <= 0 else "MEDIUM",
                })

    # 2. Workflow step-skip check (calling completion step without precondition)
    skip_url = str(cfg.get("step_skip_url") or "").strip()
    if skip_url:
        r_skip = _send_json(skip_url, method, headers, base_body)
        if _is_semantic_accept(r_skip):
            anomalies.append({
                "type": "workflow_step_skip_accepted",
                "url": skip_url,
                "status": r_skip["status"],
                "body_excerpt": (r_skip.get("body") or "")[:240],
                "severity": "HIGH",
            })

    # 3. Cross-account resource replay (when alt_headers provided)
    verify_url = str(cfg.get("verify_url") or "").strip()
    if alt_headers and (verify_url or url):
        tgt = verify_url or url
        r_owner = _send_json(tgt, "GET", headers, None)
        r_alt = _send_json(tgt, "GET", alt_headers, None)
        if _is_semantic_accept(r_owner) and _is_semantic_accept(r_alt):
            if _normalize_body_sig(r_owner.get("body", "")) == _normalize_body_sig(r_alt.get("body", "")):
                anomalies.append({
                    "type": "cross_account_resource_replay",
                    "url": tgt,
                    "status": r_alt["status"],
                    "severity": "HIGH",
                })

    # 4. Replay/idempotency check (strictly gated by allow_race)
    if allow_race and cfg.get("idempotency_probe"):
        r1 = _send_json(url, method, headers, base_body)
        r2 = _send_json(url, method, headers, base_body)
        if _is_semantic_accept(r1) and _is_semantic_accept(r2):
            sig1 = _normalize_body_sig(r1.get("body", ""))
            sig2 = _normalize_body_sig(r2.get("body", ""))
            # Reject static cached/idempotent 200 responses unless request bodies created distinct state/records
            if (r1.get("body") or "") != (r2.get("body") or "") or sig1 != sig2 or method == "POST":
                # If POST returns identical empty/cached ack, still require non-idempotent hint or body delta
                if (r1.get("body") or "") != (r2.get("body") or "") or '"id"' in (r1.get("body") or "").lower() or '"order' in (r1.get("body") or "").lower():
                    anomalies.append({
                        "type": "missing_idempotency_guard",
                        "url": url,
                        "status_pair": [r1["status"], r2["status"]],
                        "severity": "MEDIUM",
                    })

    return {
        "status": "completed",
        "url": url,
        "anomalies": anomalies,
        "anomalies_count": len(anomalies),
    }


def main():
    ap = argparse.ArgumentParser(description="ARTEX Business Logic Invariant Verifier")
    ap.add_argument("--config-json", default="")
    args = ap.parse_args()
    cfg = json.loads(args.config_json) if args.config_json else json.loads(open(0, encoding="utf-8").read() or "{}")
    print(json.dumps(run_invariant_suite(cfg), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
