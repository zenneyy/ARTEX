#!/usr/bin/env python3
"""
skills/browser-extension-audit/scripts/ext_dynamic_driver.py
Multi-browser dynamic WebExtension security testing harness:
  - Chromium / Edge / Chrome via Playwright launch_persistent_context (--headless=new + --load-extension + CDP)
  - Firefox via Selenium + GeckoDriver (install_addon(..., temporary=True) + moz-extension://)
  - Cross-browser differential engine comparison
Zero hardcoded extension rules or static payload catalogs: executes caller/agent-authored
probes, attacker HTML/JS harnesses, and IPC message sets directly against live extensions.
"""

from __future__ import annotations

import argparse
import glob
import http.server
import json
import os
import re
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)

try:
    from artex_guard import (
        allow_internal_targets as _guard_allow_internal,
        check_ssrf_url as _check_ssrf_url,
    )
except Exception:  # pragma: no cover
    def _guard_allow_internal() -> bool:
        return os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS") == "1"

    def _check_ssrf_url(url: str, allow_internal: bool = False, skip_dns: bool = False):
        return url

try:
    from playwright.sync_api import sync_playwright  # type: ignore
    _PW_OK = True
    _PW_ERR = ""
except Exception as exc:
    sync_playwright = None
    _PW_OK = False
    _PW_ERR = str(exc)

try:
    from selenium import webdriver as _sel_webdriver  # type: ignore
    from selenium.webdriver.firefox.options import Options as _FFOptions  # type: ignore
    from selenium.webdriver.firefox.service import Service as _FFService  # type: ignore
    _SEL_OK = True
    _SEL_ERR = ""
except Exception as exc:
    _sel_webdriver = None
    _FFOptions = None
    _FFService = None
    _SEL_OK = False
    _SEL_ERR = str(exc)


def _find_full_chromium() -> str:
    """Locate full Chromium binary (NOT chromium_headless_shell which strips extensions)."""
    cands = [
        os.environ.get("ARTEX_CHROMIUM_BIN", ""),
        os.environ.get("CHROMIUM_PATH", ""),
    ]
    pw_roots = [
        os.environ.get("PLAYWRIGHT_BROWSERS_PATH", ""),
        "/opt/ms-playwright",
        "/root/.cache/ms-playwright",
        os.path.join(os.path.expanduser("~"), ".cache", "ms-playwright"),
    ]
    for root in pw_roots:
        if not root:
            continue
        for pat in (
            os.path.join(root, "chromium-*", "chrome-linux*", "chrome"),
            os.path.join(root, "chromium-*", "chrome-win*", "chrome.exe"),
            os.path.join(root, "chromium-*", "chrome-mac*", "Chromium.app", "Contents", "MacOS", "Chromium"),
        ):
            cands.extend(sorted(glob.glob(pat), reverse=True))
    for bin_name in ("chromium", "chromium-browser"):
        found = shutil.which(bin_name)
        if found:
            cands.append(found)
    for c in cands:
        if c and os.path.isfile(c) and "headless_shell" not in c:
            return c
    return ""


def _find_edge() -> str:
    cands = [
        os.environ.get("ARTEX_EDGE_BIN", ""),
        shutil.which("microsoft-edge") or "",
        shutil.which("microsoft-edge-stable") or "",
        shutil.which("msedge") or "",
        "/usr/bin/microsoft-edge",
        "/usr/bin/microsoft-edge-stable",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return ""


def _find_chrome() -> str:
    cands = [
        os.environ.get("ARTEX_CHROME_BIN", ""),
        shutil.which("google-chrome-for-testing") or "",
        shutil.which("google-chrome") or "",
        shutil.which("google-chrome-stable") or "",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return ""


def _find_firefox_and_driver() -> tuple[str, str]:
    ff_cands = [
        os.environ.get("ARTEX_FIREFOX_BIN", ""),
        shutil.which("firefox-esr") or "",
        shutil.which("firefox") or "",
        "/usr/bin/firefox-esr",
        "/usr/bin/firefox",
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
    ]
    gd_cands = [
        os.environ.get("ARTEX_GECKODRIVER_BIN", ""),
        shutil.which("geckodriver") or "",
        "/usr/local/bin/geckodriver",
        "/usr/bin/geckodriver",
    ]
    ff = next((c for c in ff_cands if c and os.path.isfile(c)), "")
    gd = next((c for c in gd_cands if c and os.path.isfile(c)), "")
    return ff, gd


def detect_browsers() -> dict[str, Any]:
    chromium_bin = _find_full_chromium()
    edge_bin = _find_edge()
    chrome_bin = _find_chrome()
    ff_bin, gd_bin = _find_firefox_and_driver()
    custom_bin = os.environ.get("ARTEX_CUSTOM_BROWSER_BIN", "").strip()
    custom_kind = os.environ.get("ARTEX_CUSTOM_BROWSER_ENGINE", "chromium").strip().lower()

    engines: list[dict[str, Any]] = [
        {
            "engine": "chromium",
            "label": "Chromium (Playwright Persistent + --headless=new + CDP)",
            "available": bool(_PW_OK and chromium_bin),
            "binary": chromium_bin,
            "driver": "playwright_cdp" if _PW_OK else f"missing_playwright: {_PW_ERR}",
            "supports_mv2": True,
            "supports_mv3": True,
            "supports_unpacked": True,
            "notes": "Recommended default for Chrome/Chromium MV2/MV3 extensions; avoids Chrome 137+ --load-extension removal.",
        },
        {
            "engine": "msedge",
            "label": "Microsoft Edge (Playwright Persistent + CDP)",
            "available": bool(_PW_OK and edge_bin),
            "binary": edge_bin,
            "driver": "playwright_cdp" if _PW_OK else f"missing_playwright: {_PW_ERR}",
            "supports_mv2": True,
            "supports_mv3": True,
            "supports_unpacked": True,
            "notes": "Auto-detected when Microsoft Edge is installed (or built with ARTEX_INSTALL_EDGE=1).",
        },
        {
            "engine": "firefox",
            "label": "Mozilla Firefox (Selenium + GeckoDriver temporary XPI)",
            "available": bool(_SEL_OK and ff_bin and gd_bin),
            "binary": ff_bin,
            "driver": gd_bin or (f"missing_selenium: {_SEL_ERR}" if not _SEL_OK else "missing_geckodriver"),
            "supports_mv2": True,
            "supports_mv3": True,
            "supports_unpacked": True,
            "notes": "Loads unsigned .xpi / unpacked WebExtensions via install_addon(..., temporary=True).",
        },
        {
            "engine": "chrome",
            "label": "Google Chrome / Chrome for Testing",
            "available": bool(_PW_OK and chrome_bin),
            "binary": chrome_bin,
            "driver": "playwright_cdp" if _PW_OK else f"missing_playwright: {_PW_ERR}",
            "supports_mv2": False,
            "supports_mv3": True,
            "supports_unpacked": True,
            "notes": "Branded Chrome >=137 drops --load-extension; prefer unbranded chromium or Chrome for Testing.",
        },
    ]
    if custom_bin and os.path.isfile(custom_bin):
        engines.append({
            "engine": "custom",
            "label": f"Custom Browser ({custom_kind})",
            "available": bool(_PW_OK if custom_kind != "firefox" else (_SEL_OK and gd_bin)),
            "binary": custom_bin,
            "driver": "custom_" + custom_kind,
            "supports_mv2": True,
            "supports_mv3": True,
            "supports_unpacked": True,
        })

    available_names = [e["engine"] for e in engines if e["available"]]
    return {
        "status": "ok",
        "playwright_ready": _PW_OK,
        "selenium_ready": _SEL_OK,
        "available_engines": available_names,
        "engines": engines,
    }


def _should_disable_sandbox() -> bool:
    if os.environ.get("ARTEX_DISABLE_CHROMIUM_SANDBOX") == "1" or os.path.exists("/.dockerenv"):
        return True
    geteuid = getattr(os, "geteuid", None)
    return callable(geteuid) and geteuid() == 0


class _ControlledHarnessServer:
    """Ephemeral loopback HTTP server serving caller-authored attacker HTML/JS during a probe."""

    def __init__(self, html_body: str, extra_routes: dict[str, str] | None = None):
        self.html_body = html_body
        self.extra_routes = extra_routes or {}
        self.hits: list[dict[str, Any]] = []
        self._httpd: socketserver.TCPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url = ""

    def __enter__(self) -> "_ControlledHarnessServer":
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/beacon":
                    parent.hits.append({"method": "GET", "path": self.path, "query": parsed.query, "headers": dict(self.headers)})
                    self.send_response(200)
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"ACK")
                    return
                body = parent.extra_routes.get(parsed.path, parent.html_body)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body.encode("utf-8"))

            def do_POST(self):  # noqa: N802
                length = min(int(self.headers.get("Content-Length") or "0"), 128 * 1024)
                raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
                parent.hits.append({"method": "POST", "path": self.path, "body": raw[:4096], "headers": dict(self.headers)})
                self.send_response(200)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(b"ACK")

        socketserver.TCPServer.allow_reuse_address = True
        self._httpd = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


def _load_manifest_for_driver(ext_dir: Path) -> dict[str, Any]:
    mp = ext_dir / "manifest.json"
    if not mp.is_file():
        subs = list(ext_dir.glob("*/manifest.json"))
        if len(subs) == 1:
            mp = subs[0]
    if not mp.is_file():
        raise FileNotFoundError(f"manifest.json not found in {ext_dir}")
    return json.loads(mp.read_text(encoding="utf-8-sig", errors="replace"))


def _resolve_ext_root(ext_dir: Path) -> Path:
    if (ext_dir / "manifest.json").is_file():
        return ext_dir.resolve()
    subs = list(ext_dir.glob("*/manifest.json"))
    if len(subs) == 1:
        return subs[0].parent.resolve()
    raise FileNotFoundError(f"manifest.json not found in {ext_dir}")


def _build_harness_html(attacker_html: str, attacker_script: str, ipc_messages: list[Any], ext_id: str, beacon_url: str) -> str:
    if attacker_html.strip():
        return attacker_html.replace("{{EXT_ID}}", ext_id).replace("{{BEACON_URL}}", beacon_url)
    ipc_json = json.dumps(ipc_messages or [])
    custom_js = (attacker_script or "").replace("{{EXT_ID}}", ext_id).replace("{{BEACON_URL}}", beacon_url)
    return f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>ARTEX Extension Harness</title></head>
<body>
<div id="artex-root">ready</div>
<script>
window.__artex_ext_events = [];
window.__artex_ext_hit = null;
window.__artex_ext_errors = [];
window.addEventListener("error", function(ev) {{
  window.__artex_ext_errors.push(String(ev.message || ev.error || "error"));
}});
window.addEventListener("securitypolicyviolation", function(ev) {{
  window.__artex_ext_errors.push("CSP:" + ev.violatedDirective + ":" + ev.blockedURI);
}});
window.addEventListener("message", function(ev) {{
  window.__artex_ext_events.push({{origin: ev.origin, data: ev.data}});
}});
(async function() {{
  const extId = {json.dumps(ext_id)};
  const beaconUrl = {json.dumps(beacon_url)};
  const messages = {ipc_json};
  for (const msg of messages) {{
    try {{ window.postMessage(msg, "*"); }} catch (e) {{ window.__artex_ext_errors.push(String(e)); }}
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage && extId) {{
      try {{
        chrome.runtime.sendMessage(extId, msg, function(resp) {{
          const le = chrome.runtime.lastError ? chrome.runtime.lastError.message : null;
          window.__artex_ext_events.push({{channel: "runtime.sendMessage", resp: resp, lastError: le}});
        }});
      }} catch (e) {{ window.__artex_ext_errors.push(String(e)); }}
    }}
  }}
  try {{
    {custom_js}
  }} catch (e) {{
    window.__artex_ext_errors.push("script_err:" + String(e));
  }}
}})();
</script>
</body>
</html>"""


def _collect_manifest_views(manifest: dict[str, Any]) -> list[tuple[str, str]]:
    views: list[tuple[str, str]] = []
    for k in ("action", "browser_action", "page_action"):
        a = manifest.get(k)
        if isinstance(a, dict) and a.get("default_popup"):
            views.append(("popup", str(a["default_popup"])))
    if manifest.get("options_page"):
        views.append(("options", str(manifest["options_page"])))
    if isinstance(manifest.get("options_ui"), dict) and manifest["options_ui"].get("page"):
        views.append(("options", str(manifest["options_ui"]["page"])))
    if isinstance(manifest.get("side_panel"), dict) and manifest["side_panel"].get("default_path"):
        views.append(("side_panel", str(manifest["side_panel"]["default_path"])))
    if manifest.get("devtools_page"):
        views.append(("devtools", str(manifest["devtools_page"])))
    for war in manifest.get("web_accessible_resources") or []:
        res_list = [war] if isinstance(war, str) else list((war or {}).get("resources") or [])
        for r in res_list:
            rs = str(r)
            if rs.lower().endswith((".html", ".htm")):
                views.append(("war", rs))
    return views


def run_chromium_family(
    engine: str,
    ext_root: Path,
    mode: str,
    target_url: str,
    attacker_html: str,
    attacker_script: str,
    ipc_messages: list[Any],
    proxy: str,
    timeout_sec: int,
    allow_internal: bool,
) -> dict[str, Any]:
    if not _PW_OK or sync_playwright is None:
        return {"engine": engine, "status": "unavailable", "error": f"playwright unavailable: {_PW_ERR}"}

    if engine == "msedge":
        binary = _find_edge()
    elif engine == "chrome":
        binary = _find_chrome()
    elif engine == "custom":
        binary = os.environ.get("ARTEX_CUSTOM_BROWSER_BIN", "").strip()
    else:
        binary = _find_full_chromium()

    if not binary:
        return {"engine": engine, "status": "unavailable", "error": f"no binary found for engine={engine}"}

    if target_url:
        _check_ssrf_url(target_url, allow_internal=allow_internal)

    manifest = _load_manifest_for_driver(ext_root)
    profile_dir = tempfile.mkdtemp(prefix=f"artex_ext_{engine}_")
    launch_args = [
        "--headless=new",
        f"--disable-extensions-except={ext_root}",
        f"--load-extension={ext_root}",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if _should_disable_sandbox():
        launch_args.extend(["--no-sandbox", "--disable-setuid-sandbox"])

    ctx_kwargs: dict[str, Any] = {
        "executable_path": binary,
        "headless": False,  # Required so Playwright passes --headless=new without swapping to headless_shell
        "args": launch_args,
        "ignore_https_errors": bool(proxy or os.environ.get("ARTEX_PW_IGNORE_HTTPS_ERRORS") == "1"),
        "viewport": {"width": 1280, "height": 720},
    }
    if proxy:
        ctx_kwargs["proxy"] = {"server": proxy}

    console_logs: list[str] = []
    page_errors: list[str] = []
    sw_urls: list[str] = []
    ext_id = ""
    surface_results: list[dict[str, Any]] = []
    storage_dump: dict[str, Any] = {}
    harness_obs: dict[str, Any] = {}

    try:
        with sync_playwright() as pw:
            context = pw.chromium.launch_persistent_context(profile_dir, **ctx_kwargs)
            try:
                # Wait briefly for MV3 Service Worker or MV2 Background Page to initialize
                deadline = time.time() + min(max(timeout_sec, 4), 12)
                while time.time() < deadline:
                    for sw in context.service_workers:
                        if sw.url.startswith("chrome-extension://"):
                            sw_urls.append(sw.url)
                            ext_id = urllib.parse.urlparse(sw.url).hostname or ext_id
                    for bp in context.background_pages:
                        if bp.url.startswith("chrome-extension://"):
                            sw_urls.append(bp.url)
                            ext_id = urllib.parse.urlparse(bp.url).hostname or ext_id
                    if ext_id:
                        break
                    time.sleep(0.25)

                page = context.pages[0] if context.pages else context.new_page()
                page.on("console", lambda msg: console_logs.append(f"[{msg.type}] {msg.text}"[:300]))
                page.on("pageerror", lambda err: page_errors.append(str(err)[:300]))

                # Fallback extension ID discovery via chrome://extensions if extension has no background SW/page
                if not ext_id:
                    try:
                        cdp = context.new_cdp_session(page)
                        targets = cdp.send("Target.getTargets").get("targetInfos") or []
                        for ti in targets:
                            tu = str(ti.get("url") or "")
                            if tu.startswith("chrome-extension://"):
                                ext_id = urllib.parse.urlparse(tu).hostname or ""
                                if ext_id:
                                    break
                    except Exception:
                        pass
                if not ext_id:
                    try:
                        page.goto("chrome://extensions/", wait_until="domcontentloaded", timeout=6000)
                        ext_id = str(page.evaluate("""() => {
                            const mgr = document.querySelector('extensions-manager');
                            if (!mgr || !mgr.shadowRoot) return '';
                            const list = mgr.shadowRoot.querySelector('extensions-item-list');
                            if (!list || !list.shadowRoot) return '';
                            const item = list.shadowRoot.querySelector('extensions-item');
                            return item ? (item.getAttribute('id') || '') : '';
                        }""") or "")
                    except Exception:
                        pass

                ext_origin = f"chrome-extension://{ext_id}" if ext_id else ""

                if mode in ("probe_surfaces", "inspect_storage", "inspect_background_sw"):
                    for kind, rel_view in _collect_manifest_views(manifest):
                        if not ext_origin:
                            continue
                        vurl = f"{ext_origin}/{rel_view.lstrip('/')}"
                        vpage = context.new_page()
                        v_errs: list[str] = []
                        vpage.on("pageerror", lambda e, arr=v_errs: arr.append(str(e)[:250]))
                        try:
                            resp = vpage.goto(vurl, wait_until="domcontentloaded", timeout=8000)
                            vpage.wait_for_timeout(350)
                            title = vpage.title()
                            html_len = len(vpage.content())
                            surface_results.append({
                                "kind": kind,
                                "url": vurl,
                                "status": resp.status if resp else 0,
                                "title": title,
                                "html_len": html_len,
                                "errors": v_errs,
                            })
                            if mode == "inspect_storage" and not storage_dump:
                                try:
                                    storage_dump = vpage.evaluate("""async () => {
                                        const out = {localStorage: {}, chrome_local: {}, chrome_sync: {}};
                                        for (let i = 0; i < localStorage.length; i++) {
                                            const k = localStorage.key(i);
                                            out.localStorage[k] = localStorage.getItem(k);
                                        }
                                        if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
                                            out.chrome_local = await chrome.storage.local.get(null);
                                        }
                                        return out;
                                    }""")
                                except Exception as se:
                                    storage_dump = {"error": str(se)}
                        except Exception as ve:
                            surface_results.append({"kind": kind, "url": vurl, "error": str(ve)})
                        finally:
                            vpage.close()

                if mode == "run_attacker_harness":
                    with _ControlledHarnessServer("") as srv:
                        beacon_url = srv.base_url + "/beacon"
                        srv.html_body = _build_harness_html(attacker_html, attacker_script, ipc_messages, ext_id, beacon_url)
                        if target_url:
                            try:
                                page.goto(target_url, wait_until="domcontentloaded", timeout=12000)
                                page.wait_for_timeout(400)
                            except Exception as te:
                                page_errors.append(f"target_nav:{te}")
                        atk_page = context.new_page()
                        atk_page.on("console", lambda msg: console_logs.append(f"[harness:{msg.type}] {msg.text}"[:300]))
                        atk_page.on("pageerror", lambda err: page_errors.append(f"harness:{err}"[:300]))
                        atk_page.goto(srv.base_url + "/", wait_until="domcontentloaded", timeout=10000)
                        atk_page.wait_for_timeout(1200)
                        eval_state = atk_page.evaluate("""() => ({
                            url: location.href,
                            hit: window.__artex_ext_hit ?? null,
                            events: window.__artex_ext_events || [],
                            errors: window.__artex_ext_errors || [],
                            body_text: (document.body && document.body.innerText || '').slice(0, 600),
                            dom_html: (document.body && document.body.innerHTML || '').slice(0, 1200),
                        })""")
                        atk_page.close()

                        # Also inspect extension background SW/storage side effects if available
                        sw_eval = None
                        if context.service_workers:
                            try:
                                sw_eval = context.service_workers[0].evaluate("""async () => {
                                    const out = {href: self.location ? self.location.href : ''};
                                    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
                                        out.storage_local = await chrome.storage.local.get(null);
                                    }
                                    return out;
                                }""")
                            except Exception as swe:
                                sw_eval = {"error": str(swe)}

                        harness_obs = {
                            "attacker_origin": srv.base_url,
                            "eval_state": eval_state,
                            "beacon_hits": srv.hits[:25],
                            "service_worker_state": sw_eval,
                        }
            finally:
                context.close()
    except Exception as exc:
        return {
            "engine": engine,
            "binary": binary,
            "status": "error",
            "error": str(exc),
            "console_logs": console_logs[:40],
            "page_errors": page_errors[:30],
        }
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)

    csp_blocked = any("CSP:" in e or "Content Security Policy" in e for e in page_errors + console_logs + (harness_obs.get("eval_state", {}).get("errors") or []))
    return {
        "engine": engine,
        "binary": binary,
        "status": "ok",
        "extension_id": ext_id,
        "extension_origin": f"chrome-extension://{ext_id}" if ext_id else "",
        "background_targets": sorted(set(sw_urls)),
        "surfaces": surface_results,
        "storage": storage_dump,
        "harness": harness_obs,
        "csp_blocked": csp_blocked,
        "console_logs": console_logs[:60],
        "page_errors": page_errors[:40],
    }


def _pack_temp_xpi(ext_root: Path) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="artex_ff_xpi_")) / "addon.xpi"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(ext_root.rglob("*")):
            if p.is_file():
                zf.write(p, p.relative_to(ext_root).as_posix())
    return tmp


def run_firefox_driver(
    ext_root: Path,
    mode: str,
    target_url: str,
    attacker_html: str,
    attacker_script: str,
    ipc_messages: list[Any],
    proxy: str,
    allow_internal: bool,
) -> dict[str, Any]:
    ff_bin, gd_bin = _find_firefox_and_driver()
    if not _SEL_OK or not ff_bin or not gd_bin or _sel_webdriver is None:
        return {
            "engine": "firefox",
            "status": "unavailable",
            "error": f"firefox/geckodriver/selenium unavailable (ff={bool(ff_bin)}, gd={bool(gd_bin)}, sel={_SEL_OK})",
        }

    if target_url:
        _check_ssrf_url(target_url, allow_internal=allow_internal)

    manifest = _load_manifest_for_driver(ext_root)
    xpi_path = _pack_temp_xpi(ext_root)
    opts = _FFOptions()
    opts.binary_location = ff_bin
    opts.add_argument("-headless")
    opts.set_preference("xpinstall.signatures.required", False)
    opts.set_preference("extensions.experiments.enabled", True)
    if proxy:
        parsed = urllib.parse.urlparse(proxy if "://" in proxy else "http://" + proxy)
        if parsed.hostname and parsed.port:
            opts.set_preference("network.proxy.type", 1)
            opts.set_preference("network.proxy.http", parsed.hostname)
            opts.set_preference("network.proxy.http_port", int(parsed.port))
            opts.set_preference("network.proxy.ssl", parsed.hostname)
            opts.set_preference("network.proxy.ssl_port", int(parsed.port))

    driver = None
    addon_id = ""
    ext_uuid = ""
    surface_results: list[dict[str, Any]] = []
    harness_obs: dict[str, Any] = {}
    errors: list[str] = []

    try:
        service = _FFService(executable_path=gd_bin)
        driver = _sel_webdriver.Firefox(service=service, options=opts)
        driver.set_page_load_timeout(15)
        addon_id = str(driver.install_addon(str(xpi_path), temporary=True) or "")

        # Resolve moz-extension://<uuid> from Firefox runtime profile prefs
        prof_path = driver.capabilities.get("moz:profile") or ""
        if prof_path:
            prefs_file = Path(prof_path) / "prefs.js"
            if prefs_file.is_file():
                m = re.search(r"""user_pref\("extensions\.webextensions\.uuids",\s*"(.+?)"\);""", prefs_file.read_text(errors="ignore"))
                if m:
                    try:
                        raw_map = json.loads(m.group(1).replace('\\"', '"'))
                        if addon_id and addon_id in raw_map:
                            ext_uuid = str(raw_map[addon_id])
                        elif raw_map:
                            ext_uuid = str(next(iter(raw_map.values())))
                    except Exception:
                        pass

        ext_origin = f"moz-extension://{ext_uuid}" if ext_uuid else ""

        if mode in ("probe_surfaces", "inspect_storage"):
            for kind, rel_view in _collect_manifest_views(manifest):
                if not ext_origin:
                    continue
                vurl = f"{ext_origin}/{rel_view.lstrip('/')}"
                try:
                    driver.get(vurl)
                    time.sleep(0.35)
                    surface_results.append({
                        "kind": kind,
                        "url": vurl,
                        "title": driver.title,
                        "html_len": len(driver.page_source or ""),
                    })
                except Exception as ve:
                    surface_results.append({"kind": kind, "url": vurl, "error": str(ve)})

        if mode == "run_attacker_harness":
            with _ControlledHarnessServer("") as srv:
                beacon_url = srv.base_url + "/beacon"
                srv.html_body = _build_harness_html(attacker_html, attacker_script, ipc_messages, ext_uuid or addon_id, beacon_url)
                if target_url:
                    try:
                        driver.get(target_url)
                        time.sleep(0.4)
                    except Exception as te:
                        errors.append(f"target_nav:{te}")
                driver.get(srv.base_url + "/")
                time.sleep(1.2)
                eval_state = driver.execute_script("""return {
                    url: location.href,
                    hit: window.__artex_ext_hit ?? null,
                    events: window.__artex_ext_events || [],
                    errors: window.__artex_ext_errors || [],
                    body_text: (document.body && document.body.innerText || '').slice(0, 600),
                    dom_html: (document.body && document.body.innerHTML || '').slice(0, 1200)
                };""")
                harness_obs = {
                    "attacker_origin": srv.base_url,
                    "eval_state": eval_state,
                    "beacon_hits": srv.hits[:25],
                }
    except Exception as exc:
        return {"engine": "firefox", "binary": ff_bin, "status": "error", "error": str(exc), "errors": errors}
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass
        shutil.rmtree(xpi_path.parent, ignore_errors=True)

    return {
        "engine": "firefox",
        "binary": ff_bin,
        "status": "ok",
        "addon_id": addon_id,
        "extension_id": ext_uuid or addon_id,
        "extension_origin": f"moz-extension://{ext_uuid}" if ext_uuid else "",
        "surfaces": surface_results,
        "harness": harness_obs,
        "errors": errors,
    }


def run_multi_browser(
    engines_req: list[str],
    ext_dir: str,
    mode: str,
    target_url: str,
    attacker_html: str,
    attacker_script: str,
    ipc_messages: list[Any],
    proxy: str,
    timeout_sec: int,
    allow_internal: bool,
) -> dict[str, Any]:
    matrix = detect_browsers()
    if mode == "detect":
        return matrix

    ext_root = _resolve_ext_root(Path(ext_dir))
    avail = matrix["available_engines"]
    if not engines_req or "all_available" in engines_req:
        selected = avail or ["chromium"]
    else:
        selected = [e.strip().lower() for e in engines_req if e.strip()]

    results: list[dict[str, Any]] = []
    for eng in selected:
        if eng == "firefox":
            res = run_firefox_driver(ext_root, mode, target_url, attacker_html, attacker_script, ipc_messages, proxy, allow_internal)
        else:
            res = run_chromium_family(eng, ext_root, mode, target_url, attacker_html, attacker_script, ipc_messages, proxy, timeout_sec, allow_internal)
        results.append(res)

    # Cross-browser differential summary
    diff_notes: list[str] = []
    if len(results) > 1:
        hits_by_eng = {}
        csp_by_eng = {}
        for r in results:
            eng = r.get("engine")
            ev = (r.get("harness") or {}).get("eval_state") or {}
            hits_by_eng[eng] = bool(ev.get("hit") or (r.get("harness") or {}).get("beacon_hits"))
            csp_by_eng[eng] = bool(r.get("csp_blocked"))
        if len(set(hits_by_eng.values())) > 1:
            diff_notes.append(f"Cross-browser execution divergence detected: {hits_by_eng}")
        if len(set(csp_by_eng.values())) > 1:
            diff_notes.append(f"Cross-browser CSP enforcement divergence detected: {csp_by_eng}")

    return {
        "status": "ok",
        "mode": mode,
        "extension_root": str(ext_root),
        "engines_requested": selected,
        "results": results,
        "differential_notes": diff_notes,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="ARTEX Multi-Browser Extension Dynamic Security Driver")
    ap.add_argument("--mode", default="detect", choices=["detect", "probe_surfaces", "run_attacker_harness", "inspect_storage", "inspect_background_sw", "compare_browsers"])
    ap.add_argument("--ext-dir", default="", help="Unpacked extension directory containing manifest.json")
    ap.add_argument("--engines", default="", help="Comma-separated engines: chromium,msedge,firefox,chrome,custom,all_available")
    ap.add_argument("--target-url", default="", help="Optional authorized in-scope webpage to visit before harness")
    ap.add_argument("--attacker-html", default="", help="Optional custom HTML page served by controlled attacker origin")
    ap.add_argument("--attacker-script", default="", help="Optional custom JS snippet executed inside attacker origin")
    ap.add_argument("--ipc-messages-json", default="[]", help="JSON array of IPC/postMessage payloads to dispatch")
    ap.add_argument("--proxy", default="", help="Optional ARTEX/Burp HTTP proxy URL")
    ap.add_argument("--timeout-sec", type=int, default=15)
    ap.add_argument("--allow-internal-targets", action="store_true")
    args = ap.parse_args()

    allow_internal = bool(args.allow_internal_targets or _guard_allow_internal())
    mode = "run_attacker_harness" if args.mode == "compare_browsers" else args.mode
    engines_req = [x.strip() for x in args.engines.split(",") if x.strip()]
    if args.mode == "compare_browsers" and not engines_req:
        engines_req = ["all_available"]

    try:
        ipc_msgs = json.loads(args.ipc_messages_json or "[]")
        if not isinstance(ipc_msgs, list):
            ipc_msgs = [ipc_msgs]
    except Exception:
        ipc_msgs = []

    try:
        out = run_multi_browser(
            engines_req=engines_req,
            ext_dir=args.ext_dir,
            mode=mode,
            target_url=args.target_url,
            attacker_html=args.attacker_html,
            attacker_script=args.attacker_script,
            ipc_messages=ipc_msgs,
            proxy=args.proxy,
            timeout_sec=args.timeout_sec,
            allow_internal=allow_internal,
        )
    except Exception as exc:
        out = {"status": "error", "error": str(exc)}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        sys.exit(1)

    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
