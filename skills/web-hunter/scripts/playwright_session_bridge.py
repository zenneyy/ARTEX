#!/usr/bin/env python3
"""
skills/web-hunter/scripts/playwright_session_bridge.py
Interactive persistent Playwright browser daemon over stdin/stdout JSON-RPC.
Enables manual authentication (SSO/2FA/CAPTCHA/SPA login) directly through
the ARTEX Web Dashboard, capturing live storageState, cookies, and JWT tokens.
"""

import argparse
import base64
import glob
import ipaddress
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import traceback
from urllib.parse import unquote, urlparse, urlunparse

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_url as _shared_check_ssrf_url,
    enforce_program_profile as _enforce_program_profile,
)

try:
    from playwright.sync_api import sync_playwright
except ImportError as exc:
    sys.stdout.write(json.dumps({"ok": False, "error": f"playwright package not installed: {exc}"}) + "\n")
    sys.stdout.flush()
    sys.exit(1)

JWT_RE = re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}")


def resolve_chromium_executable():
    candidates = [
        os.environ.get("CHROME_PATH", ""),
        os.environ.get("CHROME_BIN", ""),
        os.environ.get("CHROMIUM_PATH", ""),
        os.environ.get("PUPPETEER_EXECUTABLE_PATH", ""),
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for bin_name in ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]:
        found = shutil.which(bin_name)
        if found:
            candidates.append(found)

    pw_roots = [
        os.environ.get("PLAYWRIGHT_BROWSERS_PATH", ""),
        "/root/.cache/ms-playwright",
        os.path.join(os.path.expanduser("~"), ".cache", "ms-playwright"),
    ]
    for root in pw_roots:
        if not root:
            continue
        for pat in [
            os.path.join(root, "chromium-*", "chrome-linux*", "chrome"),
            os.path.join(root, "chromium-*", "chrome-win*", "chrome.exe"),
            os.path.join(root, "chromium_headless_shell-*", "chrome-linux*", "headless_shell"),
        ]:
            candidates.extend(glob.glob(pat))

    for cand in candidates:
        if cand and os.path.isfile(cand):
            return cand
    return None


def _is_blocked_ip(ip_obj, allow_internal: bool) -> bool:
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified or str(ip_obj) == "100.100.100.200":
        return True
    if ip_obj in ipaddress.ip_network("0.0.0.0/8") or ip_obj in ipaddress.ip_network("100.64.0.0/10"):
        return True
    if not allow_internal and (ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_reserved):
        return True
    return False


def _validate_nav_url(raw_url: str, allow_internal: bool = False, has_proxy: bool = False) -> str:
    trimmed = (raw_url or "").strip()
    if not trimmed or trimmed.lower() == "about:blank":
        return "about:blank"
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", trimmed):
        trimmed = "https://" + trimmed
    _enforce_program_profile(trimmed, allow_internal=allow_internal, skip_dns=has_proxy)
    _shared_check_ssrf_url(trimmed, allow_internal=allow_internal, skip_dns=has_proxy)
    parsed = urlparse(trimmed)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"blocked Playwright URL scheme: {parsed.scheme}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("missing URL hostname")
    if host in ("metadata.google.internal", "metadata"):
        raise ValueError(f"blocked cloud metadata host: {host}")
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_blocked_ip(ip_obj, allow_internal):
            raise ValueError(f"blocked SSRF destination IP: {ip_obj}")
    except ValueError as ve:
        if "blocked" in str(ve):
            raise
        if not has_proxy:
            try:
                addrs = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80), proto=socket.IPPROTO_TCP)
                if not addrs:
                    raise ValueError(f"DNS resolution returned no addresses for {host}")
                for res in addrs:
                    addr = ipaddress.ip_address(res[4][0])
                    if _is_blocked_ip(addr, allow_internal):
                        raise ValueError(f"blocked SSRF resolved IP {addr} for {host}")
            except socket.gaierror as exc:
                raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
    return trimmed


def _confine_state_path(out_path: str, allowed_roots: list[str]) -> str:
    cleaned = (out_path or "").strip()
    if not cleaned:
        raise ValueError("out_path required")
    resolved = os.path.realpath(cleaned)
    for root in allowed_roots:
        if not root:
            continue
        r = os.path.realpath(root)
        try:
            if os.path.commonpath([r, resolved]) == r:
                return resolved
        except ValueError:
            continue
    raise ValueError(f"out_path outside allowed state directories: {out_path}")


def _playwright_proxy_config(proxy_raw: str):
    p = urlparse((proxy_raw or "").strip())
    if not p.scheme or not p.hostname:
        return {"server": proxy_raw}
    netloc = f"{p.hostname}:{p.port}" if p.port else p.hostname
    server = urlunparse((p.scheme, netloc, "", "", "", ""))
    cfg = {"server": server}
    if p.username is not None:
        cfg["username"] = unquote(p.username)
    if p.password is not None:
        cfg["password"] = unquote(p.password)
    return cfg


def _should_disable_chromium_sandbox() -> bool:
    if os.environ.get("ARTEX_ALLOW_UNSANDBOXED_CHROMIUM") == "1":
        return True
    geteuid = getattr(os, "geteuid", None)
    return callable(geteuid) and geteuid() == 0


def launch_browser(pw, headless=True):
    args = [
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if _should_disable_chromium_sandbox():
        args.extend(["--no-sandbox", "--disable-setuid-sandbox"])
    for kwargs in (
        {"headless": headless, "args": args},
        {"channel": "chrome", "headless": headless, "args": args},
    ):
        try:
            return pw.chromium.launch(**kwargs)
        except Exception:
            pass
    exe = resolve_chromium_executable()
    if exe:
        return pw.chromium.launch(executable_path=exe, headless=headless, args=args)
    return pw.chromium.launch(headless=headless, args=args)


def collect_telemetry(page, context, include_screenshot=True):
    url = ""
    title = ""
    local_storage = {}
    session_storage = {}
    try:
        url = page.url or ""
        title = page.title() or ""
    except Exception:
        pass

    try:
        storage = page.evaluate("""() => {
            const dump = (store) => {
                const out = {};
                try {
                    for (let i = 0; i < store.length && i < 60; i++) {
                        const k = store.key(i);
                        const v = store.getItem(k);
                        out[k] = typeof v === 'string' && v.length > 1000 ? v.slice(0, 1000) : v;
                    }
                } catch (e) {}
                return out;
            };
            return { local: dump(window.localStorage), session: dump(window.sessionStorage) };
        }""")
        local_storage = storage.get("local") or {}
        session_storage = storage.get("session") or {}
    except Exception:
        pass

    cookies = []
    try:
        cookies = context.cookies()
    except Exception:
        pass

    cookie_header = "; ".join(f"{c['name']}={c['value']}" for c in cookies if c.get("name"))
    jwt_set = set()
    for c in cookies:
        jwt_set.update(JWT_RE.findall(str(c.get("value", ""))))
    for v in list(local_storage.values()) + list(session_storage.values()):
        jwt_set.update(JWT_RE.findall(str(v)))

    screenshot_b64 = ""
    if include_screenshot:
        try:
            raw = page.screenshot(type="jpeg", quality=80)
            screenshot_b64 = base64.b64encode(raw).decode("ascii")
        except Exception:
            pass

    return {
        "url": url,
        "title": title,
        "width": 1280,
        "height": 720,
        "cookies": cookies,
        "cookie_header": cookie_header,
        "local_storage": local_storage,
        "session_storage": session_storage,
        "jwts": sorted(jwt_set),
        "screenshot": screenshot_b64,
    }


def main():
    parser = argparse.ArgumentParser(description="ARTEX interactive Playwright auth bridge")
    parser.add_argument("--url", default="about:blank", help="Initial URL to open")
    parser.add_argument("--headless", action="store_true", help="Run Chromium in headless mode")
    parser.add_argument("--headed", action="store_true", help="Run Chromium with visible OS window")
    parser.add_argument("--proxy", default="", help="Optional HTTP/SOCKS proxy URL")
    parser.add_argument("--storage-state", default="", help="Optional existing storageState JSON file")
    parser.add_argument("--state-dir", default="", help="Optional confined root directory for saved state files")
    parser.add_argument("--allow-internal-targets", action="store_true", help="Allow loopback/RFC1918 lab targets")
    parser.add_argument("--ignore-https-errors", action="store_true", help="Explicitly allow untrusted TLS certificates")
    args = parser.parse_args()

    headless = not args.headed
    allow_internal = bool(args.allow_internal_targets or _guard_allow_internal())
    has_proxy = bool((args.proxy or "").strip())
    initial_url = _validate_nav_url(args.url, allow_internal=allow_internal, has_proxy=has_proxy)
    allowed_state_roots = [args.state_dir, os.environ.get("ARTEX_WORK_DIR", ""), os.getcwd(), tempfile.gettempdir()]
    ignore_tls = bool(args.ignore_https_errors or os.environ.get("ARTEX_PW_IGNORE_HTTPS_ERRORS") == "1" or args.proxy)

    with sync_playwright() as pw:
        browser = launch_browser(pw, headless=headless)
        ctx_kwargs = {
            "ignore_https_errors": ignore_tls,
            "viewport": {"width": 1280, "height": 720},
        }
        if args.proxy:
            ctx_kwargs["proxy"] = _playwright_proxy_config(args.proxy)
        if args.storage_state and os.path.isfile(args.storage_state):
            ctx_kwargs["storage_state"] = args.storage_state

        context = browser.new_context(**ctx_kwargs)

        def _ssrf_route_guard(route, request):
            try:
                _validate_nav_url(request.url, allow_internal=allow_internal, has_proxy=has_proxy)
            except Exception:
                route.abort()
                return
            route.continue_()

        context.route("**/*", _ssrf_route_guard)
        page = context.new_page()

        if initial_url and initial_url != "about:blank":
            try:
                page.goto(initial_url, wait_until="domcontentloaded", timeout=25000)
                page.wait_for_timeout(400)
            except Exception:
                pass

        # Emit initial ready message with first screenshot
        ready = {"ok": True, "ready": True}
        ready.update(collect_telemetry(page, context, include_screenshot=True))
        sys.stdout.write(json.dumps(ready) + "\n")
        sys.stdout.flush()

        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                cmd = req.get("cmd", "")
                res = {"ok": True, "cmd": cmd}

                if cmd == "snapshot":
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "goto":
                    target = str(req.get("url", "")).strip()
                    if target:
                        target = _validate_nav_url(target, allow_internal=allow_internal, has_proxy=has_proxy)
                        page.goto(target, wait_until="domcontentloaded", timeout=25000)
                        page.wait_for_timeout(300)
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "back":
                    page.go_back(wait_until="domcontentloaded", timeout=15000)
                    page.wait_for_timeout(250)
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "forward":
                    page.go_forward(wait_until="domcontentloaded", timeout=15000)
                    page.wait_for_timeout(250)
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "reload":
                    page.reload(wait_until="domcontentloaded", timeout=20000)
                    page.wait_for_timeout(250)
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "click":
                    x = float(req.get("x", 0))
                    y = float(req.get("y", 0))
                    btn = str(req.get("button", "left"))
                    cnt = int(req.get("click_count", 1))
                    page.mouse.click(x, y, button=btn, click_count=cnt)
                    page.wait_for_timeout(250)
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "wheel":
                    dx = float(req.get("delta_x", 0))
                    dy = float(req.get("delta_y", 0))
                    page.mouse.wheel(dx, dy)
                    page.wait_for_timeout(150)
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "type":
                    text = str(req.get("text", ""))
                    if text:
                        page.keyboard.type(text, delay=15)
                        page.wait_for_timeout(150)
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "press":
                    key = str(req.get("key", ""))
                    if key:
                        page.keyboard.press(key)
                        page.wait_for_timeout(250)
                    res.update(collect_telemetry(page, context, include_screenshot=True))
                elif cmd == "save_state":
                    out_path = _confine_state_path(str(req.get("out_path", "")), allowed_state_roots)
                    os.makedirs(os.path.dirname(out_path), exist_ok=True)
                    state_obj = context.storage_state(path=out_path)
                    res["out_path"] = out_path
                    res["cookies_count"] = len(state_obj.get("cookies", []))
                    res["origins_count"] = len(state_obj.get("origins", []))
                    res.update(collect_telemetry(page, context, include_screenshot=False))
                elif cmd == "close":
                    sys.stdout.write(json.dumps({"ok": True, "closed": True}) + "\n")
                    sys.stdout.flush()
                    break
                else:
                    res = {"ok": False, "error": f"unknown command: {cmd}"}

                sys.stdout.write(json.dumps(res) + "\n")
                sys.stdout.flush()
            except Exception as exc:
                sys.stdout.write(json.dumps({
                    "ok": False,
                    "error": str(exc),
                    "trace": traceback.format_exc(limit=3),
                }) + "\n")
                sys.stdout.flush()

        try:
            context.close()
            browser.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
