#!/usr/bin/env python3
"""Universal headless Playwright form login helper for ARTEX.

Reads JSON config strictly from stdin (never CLI argv) so credentials never
appear in process listings. Executes real browser JS, handles hidden/dynamic
fields, WAF JS cookies, single-page apps, and 2-step (username -> password)
login flows, then returns verification status + live cookies as JSON on stdout.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import time
import urllib.parse
from typing import Any

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_host as _shared_check_ssrf_host,
    enforce_program_profile as _enforce_program_profile,
    insecure_tls_enabled as _insecure_tls_enabled,
    scale_timeout as _scale_timeout,
)


def _is_blocked_ip(host: str) -> bool:
    allow_int = bool(
        os.environ.get("ARTEX_PW_LOGIN_ALLOW_PRIVATE") == "1"
        or _guard_allow_internal()
    )
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return True
    try:
        _shared_check_ssrf_host(h, allow_internal=allow_int, skip_dns=False)
        return False
    except Exception:
        return True


def _clean_text(s: str, limit: int = 160) -> str:
    t = " ".join((s or "").split())
    if len(t) > limit:
        return t[:limit] + "…"
    return t


def _first_visible(page: Any, selectors: list[str], timeout_ms: int = 400) -> Any:
    for sel in selectors:
        if not sel:
            continue
        try:
            loc = page.locator(sel)
            cnt = min(loc.count(), 6)
            for i in range(cnt):
                cand = loc.nth(i)
                try:
                    if cand.is_visible(timeout=timeout_ms):
                        return cand
                except Exception:
                    continue
        except Exception:
            continue
    return None


def _build_user_selectors(username_field: str) -> list[str]:
    sels: list[str] = []
    uf = (username_field or "").strip()
    if uf:
        esc = uf.replace('"', '\\"')
        sels.extend([
            f'input[name="{esc}"]',
            f'input[id="{esc}"]',
        ])
    sels.extend([
        'input[autocomplete="username"]',
        'input[autocomplete="email"]',
        'input[type="email"]',
        'input[name*="user" i]:not([type="hidden"])',
        'input[name*="uid" i]:not([type="hidden"])',
        'input[name*="email" i]:not([type="hidden"])',
        'input[name*="login" i]:not([type="hidden"])',
        'input[id*="user" i]:not([type="hidden"])',
        'input[id*="uid" i]:not([type="hidden"])',
        'input[id*="email" i]:not([type="hidden"])',
        'form input[type="text"]',
        'input[type="text"]',
    ])
    return sels


def _build_pass_selectors(password_field: str) -> list[str]:
    sels: list[str] = []
    pf = (password_field or "").strip()
    if pf:
        esc = pf.replace('"', '\\"')
        sels.extend([
            f'input[name="{esc}"]',
            f'input[id="{esc}"]',
        ])
    sels.extend([
        'input[type="password"]',
        'input[autocomplete="current-password"]',
        'input[name*="pass" i]:not([type="hidden"])',
        'input[name*="pwd" i]:not([type="hidden"])',
    ])
    return sels


def _build_totp_selectors(totp_field: str = "") -> list[str]:
    sels: list[str] = []
    tf = (totp_field or "").strip()
    if tf:
        esc = tf.replace('"', '\\"')
        sels.extend([
            f'input[name="{esc}"]',
            f'input[id="{esc}"]',
        ])
    sels.extend([
        'input[autocomplete="one-time-code"]',
        'input[name*="totp" i]:not([type="hidden"])',
        'input[name*="otp" i]:not([type="hidden"])',
        'input[name*="mfa" i]:not([type="hidden"])',
        'input[name*="2fa" i]:not([type="hidden"])',
        'input[name*="code" i]:not([type="hidden"])',
        'input[id*="totp" i]:not([type="hidden"])',
        'input[id*="otp" i]:not([type="hidden"])',
        'input[id*="mfa" i]:not([type="hidden"])',
        'input[id*="2fa" i]:not([type="hidden"])',
        'input[inputmode="numeric"]:not([type="hidden"])',
    ])
    return sels


def generate_totp(secret: str, at_time: int | None = None, interval: int = 30, digits: int = 6) -> str:
    cleaned = re.sub(r"[\s=-]+", "", str(secret or "").strip()).upper()
    if not cleaned:
        return ""
    pad_len = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad_len), casefold=True)
    counter = int((time.time() if at_time is None else at_time) // max(1, int(interval)))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** int(digits))).zfill(int(digits))


def _extract_error_banner(page: Any) -> str:
    error_selectors = [
        "#fehler",
        '[role="alert"]',
        ".alert-danger",
        ".error-message",
        ".login-error",
        ".form-error",
        ".invalid-feedback",
        ".wm-form-message--error",
    ]
    for sel in error_selectors:
        try:
            loc = page.locator(sel)
            cnt = min(loc.count(), 4)
            for i in range(cnt):
                el = loc.nth(i)
                if el.is_visible(timeout=200):
                    txt = _clean_text(el.inner_text(timeout=400))
                    if txt and txt.lower() not in ("eingabe erforderlich", "required"):
                        return txt
        except Exception:
            continue
    return ""


def _submit_form(page: Any, anchor_input: Any) -> None:
    # Prefer pressing Enter on the active form input (avoids accidentally clicking
    # secondary SSO/federated login buttons like "ID Austria" or "Sign in with Google").
    try:
        anchor_input.press("Enter")
        return
    except Exception:
        pass
    btn = _first_visible(
        page,
        [
            'form button[type="submit"]:not([name*="eid" i]):not([id*="eid" i]):not([name*="sso" i])',
            'form input[type="submit"]',
            'button[type="submit"]',
            'input[type="submit"]',
        ],
        timeout_ms=400,
    )
    if btn is not None:
        btn.click(timeout=5000)


def _normalize_url_key(raw: str) -> tuple[str, str]:
    p = urllib.parse.urlparse(raw or "")
    return (p.netloc.lower(), (p.path or "/").rstrip("/") or "/")


def _playwright_proxy_config(proxy_raw: str) -> dict[str, str]:
    p = urllib.parse.urlparse((proxy_raw or "").strip())
    if not p.scheme or not p.hostname:
        return {"server": proxy_raw}
    netloc = f"{p.hostname}:{p.port}" if p.port else p.hostname
    server = urllib.parse.urlunparse((p.scheme, netloc, "", "", "", ""))
    cfg: dict[str, str] = {"server": server}
    if p.username is not None:
        cfg["username"] = urllib.parse.unquote(p.username)
    if p.password is not None:
        cfg["password"] = urllib.parse.unquote(p.password)
    return cfg


def run_login(cfg: dict[str, Any]) -> dict[str, Any]:
    login_url = str(cfg.get("login_url") or "").strip()
    username = str(cfg.get("username") or "")
    password = str(cfg.get("password") or "")
    username_field = str(cfg.get("username_field") or "username").strip()
    password_field = str(cfg.get("password_field") or "password").strip()
    totp_secret = str(cfg.get("totp_secret") or "").strip()
    totp_field = str(cfg.get("totp_field") or "").strip()
    success_contains = str(cfg.get("success_contains") or "").strip()
    proxy = str(cfg.get("proxy") or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or "").strip()
    timeout_ms = int(_scale_timeout(int(cfg.get("timeout_ms") or 20000)))
    timeout_ms = max(5000, min(timeout_ms, 90000))

    parsed = urllib.parse.urlparse(login_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {"ok": False, "detail": "invalid login_url scheme or host"}
    allow_int = bool(os.environ.get("ARTEX_PW_LOGIN_ALLOW_PRIVATE") == "1" or _guard_allow_internal())
    try:
        _enforce_program_profile(login_url, method="GET", allow_internal=allow_int, skip_dns=bool(proxy))
    except Exception as exc:
        return {"ok": False, "detail": str(exc)}
    if not proxy and _is_blocked_ip(parsed.hostname or ""):
        return {"ok": False, "detail": "blocked private/loopback target host"}

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"ok": False, "detail": f"playwright unavailable: {exc}"}

    with sync_playwright() as p:
        launch_args: dict[str, Any] = {
            "headless": True,
            "args": ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
        }
        browser = p.chromium.launch(**launch_args)
        try:
            ctx_kwargs: dict[str, Any] = {
                "viewport": {"width": 1280, "height": 800},
                "ignore_https_errors": bool(proxy or _insecure_tls_enabled()),
            }
            if proxy:
                ctx_kwargs["proxy"] = _playwright_proxy_config(proxy)
            context = browser.new_context(**ctx_kwargs)
            page = context.new_page()
            page.set_default_timeout(timeout_ms)

            last_doc_status = 0
            last_auth_error_hdr = ""

            def on_response(resp: Any) -> None:
                nonlocal last_doc_status, last_auth_error_hdr
                try:
                    if resp.request.resource_type == "document":
                        last_doc_status = resp.status
                        hdrs = resp.headers or {}
                        err_hdr = hdrs.get("x-stdportal-error") or ""
                        if err_hdr:
                            last_auth_error_hdr = err_hdr
                except Exception:
                    pass

            page.on("response", on_response)

            resp = page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)
            if resp is not None:
                last_doc_status = resp.status
            try:
                page.wait_for_load_state("networkidle", timeout=3500)
            except Exception:
                pass

            before_cookies = {(c.get("name"), c.get("value")) for c in context.cookies()}
            before_url_key = _normalize_url_key(page.url)

            user_input = _first_visible(page, _build_user_selectors(username_field), timeout_ms=800)
            pass_input = _first_visible(page, _build_pass_selectors(password_field), timeout_ms=800)

            if user_input is None and pass_input is None:
                return {
                    "ok": False,
                    "status_code": last_doc_status,
                    "final_url": page.url,
                    "detail": "未在页面找到可见的登录表单输入框（可能是非标准登录页或已登录/被拦截）",
                }

            if user_input is not None and username:
                user_input.click(timeout=3000)
                user_input.fill(username, timeout=5000)

            # Support 2-step login flows (username -> Next -> password)
            if pass_input is None and user_input is not None:
                _submit_form(page, user_input)
                try:
                    page.wait_for_load_state("networkidle", timeout=4000)
                except Exception:
                    pass
                pass_input = _first_visible(page, _build_pass_selectors(password_field), timeout_ms=2500)

            if pass_input is None:
                err_txt = _extract_error_banner(page)
                return {
                    "ok": False,
                    "status_code": last_doc_status,
                    "final_url": page.url,
                    "error_hint": err_txt,
                    "detail": f"未找到可见密码输入框{('：' + err_txt) if err_txt else ''}",
                }

            last_auth_error_hdr = ""
            pass_input.click(timeout=3000)
            pass_input.fill(password, timeout=5000)

            totp_submitted = False
            if totp_secret:
                same_page_totp = _first_visible(page, _build_totp_selectors(totp_field), timeout_ms=350)
                if same_page_totp is not None:
                    code = generate_totp(totp_secret)
                    if code:
                        same_page_totp.click(timeout=3000)
                        same_page_totp.fill(code, timeout=5000)
                        totp_submitted = True

            _submit_form(page, pass_input)
            try:
                page.wait_for_load_state("networkidle", timeout=8000)
            except Exception:
                pass
            page.wait_for_timeout(800)

            if totp_secret and not totp_submitted:
                step2_totp = _first_visible(page, _build_totp_selectors(totp_field), timeout_ms=1500)
                if step2_totp is not None:
                    code = generate_totp(totp_secret)
                    if code:
                        step2_totp.click(timeout=3000)
                        step2_totp.fill(code, timeout=5000)
                        totp_submitted = True
                        _submit_form(page, step2_totp)
                        try:
                            page.wait_for_load_state("networkidle", timeout=8000)
                        except Exception:
                            pass
                        page.wait_for_timeout(800)

            final_url = page.url
            after_url_key = _normalize_url_key(final_url)
            after_cookies_raw = context.cookies()
            after_cookies_set = {(c.get("name"), c.get("value")) for c in after_cookies_raw}
            cookies_changed = after_cookies_set != before_cookies and len(after_cookies_raw) > 0

            still_has_pass = _first_visible(page, _build_pass_selectors(password_field), timeout_ms=350) is not None
            err_txt = _extract_error_banner(page)
            page_content = ""
            try:
                page_content = page.content()
            except Exception:
                pass

            if success_contains:
                matched = success_contains in page_content
                ok = matched and not still_has_pass
            else:
                url_changed = after_url_key != before_url_key
                auth_rejected = bool(last_auth_error_hdr and "auth" in last_auth_error_hdr.lower())
                ok = (not still_has_pass) and (not auth_rejected) and (url_changed or cookies_changed)

            if not ok:
                hint_parts = []
                if last_auth_error_hdr:
                    hint_parts.append(f"X-Stdportal-Error={last_auth_error_hdr}")
                if err_txt:
                    hint_parts.append(err_txt)
                hint = " | ".join(hint_parts)
                return {
                    "ok": False,
                    "status_code": last_doc_status or 200,
                    "final_url": final_url,
                    "error_hint": hint,
                    "detail": f"无头浏览器提交登录表单后仍未通过认证{('（' + hint + '）') if hint else ''}",
                }

            out_cookies = []
            for c in after_cookies_raw:
                out_cookies.append({
                    "name": c.get("name", ""),
                    "value": c.get("value", ""),
                    "domain": c.get("domain", ""),
                    "path": c.get("path", "/"),
                    "expires": c.get("expires", -1),
                    "httpOnly": bool(c.get("httpOnly", False)),
                    "secure": bool(c.get("secure", False)),
                })
            return {
                "ok": True,
                "status_code": last_doc_status or 200,
                "final_url": final_url,
                "totp_submitted": totp_submitted,
                "cookie_count": len(out_cookies),
                "cookies": out_cookies,
                "detail": f"无头浏览器登录成功（HTTP {last_doc_status or 200}，跳转到 {final_url}，获取 {len(out_cookies)} 个 Cookie）",
            }
        finally:
            browser.close()


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps({"ok": False, "detail": "empty stdin payload"}, ensure_ascii=False))
        return 1
    try:
        cfg = json.loads(raw)
    except Exception as exc:
        print(json.dumps({"ok": False, "detail": f"invalid json: {exc}"}, ensure_ascii=False))
        return 1
    res = run_login(cfg)
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
