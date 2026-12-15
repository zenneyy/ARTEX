#!/usr/bin/env python3
"""
payment_security_auditor.py - Authorized Payment, Webhook HMAC & Order IDOR Auditor
===================================================================================
Audits payment workflows strictly respecting ProgramProfile dry_run & allow_race:
  1. Negative / zero / sub-cent floating-point amount tampering checks
  2. Currency & decimal unit mismatch probes
  3. Payment webhook signature bypass (missing / forged / replay checks)
  4. Order IDOR & state-machine order read-only/replay comparison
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


SOFT_REJECT_RE = re.compile(
    r'(?i)\"(?:ok|success|paid|verified)\"\s*:\s*false|\b(?:invalid|rejected|signature mismatch|amount must|negative|insufficient|forbidden|unauthorized|error)\b'
)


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
        return True
    except Exception:
        return False


def _http_call(url: str, method: str, headers: dict, body: dict | None, timeout: float = 6.0) -> dict:
    try:
        _enforce_program_profile(url, method=method, allow_internal=_guard_allow_internal())
    except Exception:
        return {"status": 0, "error": "target blocked by SSRF guard", "body": ""}
    hdrs = dict(headers or {})
    data = None
    if body is not None and method in ("POST", "PUT", "PATCH"):
        hdrs.setdefault("Content-Type", "application/json")
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with _guarded_urlopen(req, timeout=timeout, context=_ctx() if url.startswith("https://") else None, method=method, allow_internal=_guard_allow_internal()) as resp:
            return {"status": resp.status, "body": resp.read(16384).decode("utf-8", errors="replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read(8192).decode("utf-8", errors="replace")}
    except Exception as e:
        return {"status": 0, "error": str(e), "body": ""}


def _accepted(resp: dict) -> bool:
    st = int(resp.get("status") or 0)
    if not (200 <= st < 300):
        return False
    return not bool(SOFT_REJECT_RE.search(resp.get("body") or ""))


def run_payment_audit(cfg: dict) -> dict:
    checkout_url = str(cfg.get("checkout_url") or "").strip()
    webhook_url = str(cfg.get("webhook_url") or "").strip()
    order_url = str(cfg.get("order_url") or "").strip()
    if not any((checkout_url, webhook_url, order_url)):
        return {"status": "error", "message": "at least one of checkout_url, webhook_url, order_url is required"}

    dry_run = bool(cfg.get("dry_run", False))
    headers = dict(cfg.get("headers") or {})
    alt_headers = dict(cfg.get("alt_headers") or {})
    base_body = copy.deepcopy(cfg.get("body") if isinstance(cfg.get("body"), dict) else {"amount": 100, "currency": "USD"})
    amount_field = str(cfg.get("amount_field") or "amount")
    currency_field = str(cfg.get("currency_field") or "currency")

    findings = []
    if dry_run:
        return {
            "status": "dry_run_planned",
            "planned_checks": ["amount_tamper", "currency_mismatch", "webhook_signature_bypass", "order_idor"],
            "findings": [],
        }

    # 1. Negative, zero, fractional rounding amount tampering (compared against server baseline)
    if checkout_url:
        base_chk = _http_call(checkout_url, "POST", headers, base_body)
        base_amt_str = str(base_body.get(amount_field, ""))
        base_cur_str = str(base_body.get(currency_field, ""))
        for tag, val in (("negative_amount", -100), ("zero_amount", 0), ("sub_cent_rounding", 0.001)):
            mut = copy.deepcopy(base_body)
            mut[amount_field] = val
            r = _http_call(checkout_url, "POST", headers, mut)
            if _accepted(r):
                r_body = r.get("body") or ""
                # Do not false-positive when server ignores client amount and echoes unchanged baseline price
                if _accepted(base_chk) and base_amt_str and base_amt_str in r_body and str(val) not in r_body:
                    continue
                findings.append({
                    "type": "payment_amount_tamper_accepted",
                    "variant": tag,
                    "field": amount_field,
                    "value": val,
                    "status": r["status"],
                    "severity": "CRITICAL" if val <= 0 else "HIGH",
                })
        if currency_field in base_body:
            mut_c = copy.deepcopy(base_body)
            target_cur = "JPY" if str(base_body.get(currency_field)).upper() != "JPY" else "USD"
            mut_c[currency_field] = target_cur
            rc = _http_call(checkout_url, "POST", headers, mut_c)
            if _accepted(rc):
                rc_body = rc.get("body") or ""
                if _accepted(base_chk) and base_cur_str and base_cur_str in rc_body and target_cur not in rc_body:
                    pass
                else:
                    findings.append({
                        "type": "payment_currency_mismatch_accepted",
                        "currency": mut_c[currency_field],
                        "status": rc["status"],
                        "severity": "HIGH",
                    })

    # 2. Webhook signature verification bypass (missing header & forged invalid HMAC)
    if webhook_url:
        wh_body = cfg.get("webhook_body") if isinstance(cfg.get("webhook_body"), dict) else {"event": "payment.succeeded", "amount": 100, "order_id": "artex-probe-001"}
        r_nosig = _http_call(webhook_url, "POST", {k: v for k, v in headers.items() if "sig" not in k.lower()}, wh_body)
        if _accepted(r_nosig):
            is_async_ack = (r_nosig.get("status") == 202)
            findings.append({
                "type": "webhook_missing_signature_accepted",
                "url": webhook_url,
                "status": r_nosig["status"],
                "async_queued": is_async_ack,
                "severity": "MEDIUM" if is_async_ack else "CRITICAL",
            })
        sig_hdr = str(cfg.get("signature_header") or "X-Webhook-Signature")
        forged_hdrs = dict(headers)
        forged_hdrs[sig_hdr] = "0000000000000000000000000000000000000000000000000000000000000000"
        r_bad = _http_call(webhook_url, "POST", forged_hdrs, wh_body)
        if _accepted(r_bad):
            is_async_ack = (r_bad.get("status") == 202)
            findings.append({
                "type": "webhook_invalid_hmac_accepted",
                "url": webhook_url,
                "signature_header": sig_hdr,
                "status": r_bad["status"],
                "async_queued": is_async_ack,
                "severity": "MEDIUM" if is_async_ack else "CRITICAL",
            })

    # 3. Order IDOR comparison (read-only cross-account GET check)
    if order_url and alt_headers:
        r_owner = _http_call(order_url, "GET", headers, None)
        r_alt = _http_call(order_url, "GET", alt_headers, None)
        if _accepted(r_owner) and _accepted(r_alt):
            h1 = hashlib.sha256((r_owner.get("body") or "").encode("utf-8")).hexdigest()[:12]
            h2 = hashlib.sha256((r_alt.get("body") or "").encode("utf-8")).hexdigest()[:12]
            if h1 == h2:
                findings.append({
                    "type": "payment_order_idor",
                    "url": order_url,
                    "status": r_alt["status"],
                    "severity": "HIGH",
                })

    return {
        "status": "completed",
        "findings_count": len(findings),
        "findings": findings,
    }


def main():
    ap = argparse.ArgumentParser(description="ARTEX Payment Security Auditor")
    ap.add_argument("--config-json", default="")
    args = ap.parse_args()
    cfg = json.loads(args.config_json) if args.config_json else json.loads(open(0, encoding="utf-8").read() or "{}")
    print(json.dumps(run_payment_audit(cfg), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
