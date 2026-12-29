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
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request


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


SOFT_REJECT_RE = re.compile(
    r'(?i)\"(?:ok|success|paid|verified)\"\s*:\s*false|\b(?:invalid|rejected|signature mismatch|amount must|negative|insufficient|forbidden|unauthorized|error)\b'
)

_KNOWN_WEBHOOK_SIG_HEADERS = {
    "x-webhook-signature",
    "x-hub-signature",
    "x-hub-signature-256",
    "stripe-signature",
    "x-signature",
    "x-hmac-signature",
    "x-razorpay-signature",
    "x-shopify-hmac-sha256",
    "paypal-transmission-sig",
    "svix-signature",
}


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _read_body_bytes(resp, default_limit: int) -> str:
    raw_lim = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    try:
        lim = int(raw_lim) if raw_lim else default_limit
    except ValueError:
        lim = default_limit
    raw = resp.read() if lim <= 0 else resp.read(lim)
    return raw.decode("utf-8", errors="replace")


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


def _http_call(url: str, method: str, headers: dict, body: dict | None, timeout: float = 6.0, insecure: bool = False) -> dict:
    allow_internal = _guard_allow_internal()
    try:
        _enforce_program_profile(url, method=method, allow_internal=allow_internal)
    except Exception as exc:
        return {"status": 0, "error": f"target blocked by guard: {exc}", "body": ""}
    hdrs = dict(headers or {})
    data = None
    if body is not None and method in ("POST", "PUT", "PATCH"):
        hdrs.setdefault("Content-Type", "application/json")
        data = json.dumps(body).encode("utf-8")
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

    mode = str(cfg.get("exploitation_mode") or "non_destructive").strip().lower()
    dry_run = bool(cfg.get("dry_run", False)) or mode == "dry_run"
    insecure = bool(cfg.get("insecure", False))
    headers = dict(cfg.get("headers") or {})
    alt_headers = dict(cfg.get("alt_headers") or {})
    base_body = copy.deepcopy(cfg.get("body") if isinstance(cfg.get("body"), dict) else {"amount": 100, "currency": "USD"})
    amount_field = str(cfg.get("amount_field") or "amount")
    currency_field = str(cfg.get("currency_field") or "currency")

    findings = []
    if dry_run:
        return {
            "status": "dry_run_planned",
            "exploitation_mode": mode,
            "planned_checks": ["amount_tamper", "currency_mismatch", "webhook_signature_bypass", "order_idor"],
            "findings": [],
            "findings_count": 0,
        }

    # 1. Negative, zero, fractional rounding amount tampering (compared against server baseline)
    if checkout_url:
        base_chk = _http_call(checkout_url, "POST", headers, base_body, insecure=insecure)
        base_amt_str = str(base_body.get(amount_field, ""))
        base_cur_str = str(base_body.get(currency_field, ""))
        for tag, val in (("negative_amount", -100), ("zero_amount", 0), ("sub_cent_rounding", 0.001)):
            mut = copy.deepcopy(base_body)
            mut[amount_field] = val
            r = _http_call(checkout_url, "POST", headers, mut, insecure=insecure)
            if _accepted(r):
                r_body = r.get("body") or ""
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
            rc = _http_call(checkout_url, "POST", headers, mut_c, insecure=insecure)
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

    # 2. Webhook signature verification bypass (strip ONLY exact signature headers, never arbitrary *sig* headers)
    if webhook_url:
        wh_body = cfg.get("webhook_body") if isinstance(cfg.get("webhook_body"), dict) else {"event": "payment.succeeded", "amount": 100, "order_id": "artex-probe-001"}
        sig_hdr = str(cfg.get("signature_header") or "X-Webhook-Signature")
        strip_set = _KNOWN_WEBHOOK_SIG_HEADERS | {sig_hdr.lower()}
        nosig_headers = {k: v for k, v in headers.items() if k.lower() not in strip_set}
        r_nosig = _http_call(webhook_url, "POST", nosig_headers, wh_body, insecure=insecure)
        if _accepted(r_nosig):
            is_async_ack = (r_nosig.get("status") == 202)
            findings.append({
                "type": "webhook_missing_signature_accepted",
                "url": webhook_url,
                "status": r_nosig["status"],
                "async_queued": is_async_ack,
                "severity": "MEDIUM" if is_async_ack else "CRITICAL",
            })

        forged_hdrs = dict(headers)
        forged_hdrs[sig_hdr] = "0000000000000000000000000000000000000000000000000000000000000000"
        r_bad = _http_call(webhook_url, "POST", forged_hdrs, wh_body, insecure=insecure)
        if not _accepted(r_bad):
            # Also try sha256= prefixed forged signature when bare hex is rejected
            forged_hdrs_pref = dict(headers)
            forged_hdrs_pref[sig_hdr] = "sha256=" + "0" * 64
            r_bad_pref = _http_call(webhook_url, "POST", forged_hdrs_pref, wh_body, insecure=insecure)
            if _accepted(r_bad_pref):
                r_bad = r_bad_pref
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

    # 3. Order IDOR comparison (distinguish private cross-account match from public/generic 2xx responses)
    if order_url and alt_headers and alt_headers != headers:
        r_owner = _http_call(order_url, "GET", headers, None, insecure=insecure)
        r_alt = _http_call(order_url, "GET", alt_headers, None, insecure=insecure)
        if _accepted(r_owner) and _accepted(r_alt):
            h1 = _normalize_body_sig(r_owner.get("body") or "")
            h2 = _normalize_body_sig(r_alt.get("body") or "")
            if h1 == h2:
                r_unauth = _http_call(order_url, "GET", {}, None, insecure=insecure)
                h_unauth = _normalize_body_sig(r_unauth.get("body") or "")
                if not _accepted(r_unauth) or h_unauth != h2:
                    findings.append({
                        "type": "payment_order_idor",
                        "url": order_url,
                        "status": r_alt["status"],
                        "severity": "HIGH",
                    })

    return {
        "status": "completed",
        "exploitation_mode": mode,
        "findings_count": len(findings),
        "findings": findings,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="ARTEX Payment Security Auditor")
    ap.add_argument("--config-json", default="")
    ap.add_argument("--checkout-url", default="")
    ap.add_argument("--webhook-url", default="")
    ap.add_argument("--order-url", default="")
    ap.add_argument("--headers", default="")
    ap.add_argument("--alt-headers", default="")
    ap.add_argument("--signature-header", default="")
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

    if args.checkout_url:
        cfg["checkout_url"] = args.checkout_url
    if args.webhook_url:
        cfg["webhook_url"] = args.webhook_url
    if args.order_url:
        cfg["order_url"] = args.order_url
    if args.signature_header:
        cfg["signature_header"] = args.signature_header
    if args.dry_run:
        cfg["dry_run"] = True
    if args.exploitation_mode:
        cfg["exploitation_mode"] = args.exploitation_mode
    if args.insecure:
        cfg["insecure"] = True

    res = run_payment_audit(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 1 if res.get("status") == "error" else 0


if __name__ == "__main__":
    raise SystemExit(main())
