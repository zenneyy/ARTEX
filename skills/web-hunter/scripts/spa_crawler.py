#!/usr/bin/env python3
# skills/web-hunter/scripts/spa_crawler.py
# Autonomous SPA Crawler & Dynamic Route Extractor using Playwright
# Target: Modern client-side Single-Page Applications (React, Vue, Angular, Next.js)

import argparse
import json
import os
import random
import re
import signal
import sys
import time
from urllib.parse import urljoin, urlparse, urldefrag
from collections import deque

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_url as _guard_url,
    guarded_urlopen as _guarded_urlopen,
    enforce_program_profile as _enforce_program_profile,
)
try:
    from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

def normalize_url(url: str) -> str:
    """Preserve SPA hash routes (#/...) while stripping inert empty fragments and trailing slash."""
    raw = (url or "").strip()
    if "#" in raw:
        base, frag = raw.split("#", 1)
        if frag.startswith("/") or frag.startswith("!/"):
            parsed = urlparse(base)
            path = parsed.path or "/"
            if len(path) > 1 and path.endswith("/"):
                path = path[:-1]
            return parsed._replace(path=path, fragment=frag).geturl()
    url, _ = urldefrag(raw)
    parsed = urlparse(url)
    path = parsed.path
    if not path:
        path = "/"
    elif len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return parsed._replace(path=path).geturl()

def is_same_origin(url_a: str, url_b: str) -> bool:
    """Check if two URLs belong to the same origin (scheme + host + port)."""
    p_a = urlparse(url_a)
    p_b = urlparse(url_b)
    return (p_a.scheme, p_a.hostname, p_a.port) == (p_b.scheme, p_b.hostname, p_b.port)

def extract_jwt_tokens(text: str) -> list:
    """Extract standard JWT patterns (header.payload.signature)."""
    jwt_pattern = re.compile(r'eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}')
    return list(set(jwt_pattern.findall(text)))

def _should_disable_chromium_sandbox() -> bool:
    if os.environ.get("ARTEX_ALLOW_UNSANDBOXED_CHROMIUM") == "1":
        return True
    geteuid = getattr(os, "geteuid", None)
    return callable(geteuid) and geteuid() == 0


def launch_browser(pw, headless=True, extra_args=None):
    """Launch Chromium browser using available system channel or bundled binary."""
    args = list(extra_args or [])
    default_flags = [
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if _should_disable_chromium_sandbox():
        default_flags.extend(["--no-sandbox", "--disable-setuid-sandbox"])
    for default_flag in default_flags:
        if default_flag not in args:
            args.append(default_flag)

    # 1. Try channel="chrome"
    try:
        return pw.chromium.launch(channel="chrome", headless=headless, args=args)
    except Exception:
        pass
    # 2. Try default bundled chromium
    try:
        return pw.chromium.launch(headless=headless, args=args)
    except Exception:
        pass
    # 3. Try explicit executable paths (Windows, Linux, Ubuntu, Debian, Docker containers)
    candidates = [
        # Environment variables
        os.environ.get("CHROME_BIN", ""),
        os.environ.get("CHROMIUM_PATH", ""),
        os.environ.get("BROWSER_PATH", ""),
        # Windows host paths
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        # Linux / Ubuntu / Debian / Docker paths
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium-browser",
        "/usr/bin/chromium",
        "/usr/lib/chromium/chromium",
        "/usr/lib/chromium-browser/chromium-browser",
        "/snap/bin/chromium",
        "/usr/local/bin/chrome",
        "/usr/local/bin/chromium",
    ]
    # Check system PATH binaries
    import shutil
    for bin_name in ["google-chrome", "google-chrome-stable", "chromium-browser", "chromium"]:
        p = shutil.which(bin_name)
        if p and p not in candidates:
            candidates.append(p)

    # Check Playwright cached browser in ~/.cache/ms-playwright/
    import glob
    home = os.path.expanduser("~")
    for pw_chrome in glob.glob(os.path.join(home, ".cache", "ms-playwright", "chromium-*", "chrome-linux", "chrome")):
        if pw_chrome not in candidates:
            candidates.append(pw_chrome)
    # Also check /root/.cache if running under alternate user in container
    for root_chrome in glob.glob("/root/.cache/ms-playwright/chromium-*/chrome-linux/chrome"):
        if root_chrome not in candidates:
            candidates.append(root_chrome)

    for c in candidates:
        if c and os.path.exists(c):
            try:
                return pw.chromium.launch(executable_path=c, headless=headless, args=args)
            except Exception:
                pass
    # 4. Try msedge
    try:
        return pw.chromium.launch(channel="msedge", headless=headless, args=args)
    except Exception:
        pass
    raise RuntimeError("Failed to launch Chromium/Chrome: no working browser executable detected.")

class SPACrawler:
    def __init__(self, entry_url: str, depth: int | None = None, max_pages: int | None = None,
                 proxy: str = None, storage_state: str = None,
                 timeout_ms: int = 30000, headless: bool = True,
                 user_agent: str = None, login_url: str = "",
                 username: str = "", password: str = "", totp_secret: str = ""):
        self.entry_url = normalize_url(entry_url)
        if depth is None:
            raw_d = os.environ.get("ARTEX_CRAWLER_MAX_DEPTH")
            if raw_d is not None and raw_d.strip() != "":
                try:
                    self.max_depth = max(0, int(raw_d.strip()))
                except Exception:
                    self.max_depth = 3
            else:
                self.max_depth = 3
        else:
            self.max_depth = max(0, int(depth))
        if max_pages is None:
            raw_p = os.environ.get("ARTEX_CRAWLER_MAX_PAGES")
            if raw_p is not None and raw_p.strip() != "":
                try:
                    max_pages = max(0, int(raw_p.strip()))
                except Exception:
                    max_pages = 25
            else:
                max_pages = 25
        else:
            max_pages = max(0, int(max_pages))
        self.max_pages = max_pages  # 0 = Unlimited convergence-driven crawl
        stall_cutoff = max(1, int(os.environ.get("ARTEX_STALL_CUTOFF") or 4))
        raw_ar = os.environ.get("ARTEX_CRAWLER_AUTH_RETRIES")
        if raw_ar is not None and raw_ar.strip() == "0":
            self.max_auth_retries = max(stall_cutoff * 2, 16)
        else:
            try:
                self.max_auth_retries = max(1, int(raw_ar or 5))
            except Exception:
                self.max_auth_retries = 5
        try:
            self.frontier_pattern_max = max(0, int(os.environ.get("ARTEX_FRONTIER_PATTERN_MAX") or (12 if self.max_pages == 0 else 0)))
        except Exception:
            self.frontier_pattern_max = 12 if self.max_pages == 0 else 0
        self.auth_lockout_guard = (os.environ.get("ARTEX_AUTH_LOCKOUT_GUARD") or "0").strip() == "1"
        self._auth_locked = False
        self._pattern_counts = {}
        self._auth_relogin_count = 0
        self._last_auth_relogin_at = 0.0
        self._auth_in_flight = False
        self.stealth_mode = (os.environ.get("ARTEX_STEALTH_MODE") or "off").strip().lower()
        try:
            self.stealth_max_rps = float(os.environ.get("ARTEX_STEALTH_MAX_RPS") or 0.0)
        except Exception:
            self.stealth_max_rps = 0.0
        try:
            self.stealth_jitter_pct = max(0, int(os.environ.get("ARTEX_STEALTH_JITTER_PCT") or 0))
        except Exception:
            self.stealth_jitter_pct = 0
        try:
            self.stealth_backoff_min_ms = max(250, int(os.environ.get("ARTEX_STEALTH_BACKOFF_MIN_MS") or (4000 if self.stealth_mode == "strict" else 1500)))
        except Exception:
            self.stealth_backoff_min_ms = 4000 if self.stealth_mode == "strict" else 1500
        self.proxy = proxy
        self.storage_state = storage_state
        self.timeout_ms = timeout_ms
        self.headless = headless
        self.login_url = (login_url or "").strip()
        self.username = username or ""
        self.password = password or ""
        self.totp_secret = (totp_secret or "").strip()
        self.user_agent = user_agent or (os.environ.get("ARTEX_OPSEC_USER_AGENT") or "").strip() or (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        )
        self.out_json_path = ""
        self._stop_requested = False
        self._last_req_ts = 0.0

        self.visited_urls = set()
        self.discovered_routes = []
        self.discovered_endpoints = {}
        self.forms = []
        self.network_log = []
        self.auth_artifacts = {
            "cookies": [],
            "local_storage": {},
            "session_storage": {},
            "jwt_tokens": []
        }

    def _intercept_request(self, request):
        try:
            req_data = {
                "url": request.url,
                "method": request.method,
                "resource_type": request.resource_type,
                "headers": dict(request.headers),
                "post_data": request.post_data
            }
            self.network_log.append(req_data)

            # Record API/XHR/fetch endpoint
            if request.resource_type in ["fetch", "xhr", "websocket", "other"]:
                parsed = urlparse(request.url)
                endpoint_key = f"{request.method} {parsed.path}"
                if endpoint_key not in self.discovered_endpoints:
                    self.discovered_endpoints[endpoint_key] = {
                        "method": request.method,
                        "url": request.url,
                        "path": parsed.path,
                        "query": parsed.query,
                        "headers": dict(request.headers),
                        "sample_payload": request.post_data
                    }

            # Inspect auth headers
            auth_header = request.headers.get("authorization", "")
            if "Bearer " in auth_header:
                token = auth_header.split("Bearer ", 1)[1].strip()
                if token and token not in self.auth_artifacts["jwt_tokens"]:
                    self.auth_artifacts["jwt_tokens"].append(token)

            if request.post_data:
                for token in extract_jwt_tokens(request.post_data):
                    if token not in self.auth_artifacts["jwt_tokens"]:
                        self.auth_artifacts["jwt_tokens"].append(token)
        except Exception:
            pass

    def _extract_storage_state(self, page):
        """Extract localStorage and sessionStorage from the active page."""
        try:
            ls_data = page.evaluate("() => JSON.stringify(window.localStorage)")
            if ls_data:
                parsed_ls = json.loads(ls_data)
                self.auth_artifacts["local_storage"].update(parsed_ls)
                for val in parsed_ls.values():
                    if isinstance(val, str):
                        for tok in extract_jwt_tokens(val):
                            if tok not in self.auth_artifacts["jwt_tokens"]:
                                self.auth_artifacts["jwt_tokens"].append(tok)
        except Exception:
            pass

        try:
            ss_data = page.evaluate("() => JSON.stringify(window.sessionStorage)")
            if ss_data:
                parsed_ss = json.loads(ss_data)
                self.auth_artifacts["session_storage"].update(parsed_ss)
                for val in parsed_ss.values():
                    if isinstance(val, str):
                        for tok in extract_jwt_tokens(val):
                            if tok not in self.auth_artifacts["jwt_tokens"]:
                                self.auth_artifacts["jwt_tokens"].append(tok)
        except Exception:
            pass

    @staticmethod
    def _generate_totp(secret: str) -> str:
        """Compute RFC 6238 HMAC-SHA1 6-digit TOTP code for automated MFA flows."""
        import base64, hmac, hashlib, struct
        s = re.sub(r"\s+", "", secret).upper()
        if not s:
            return ""
        s += "=" * (-len(s) % 8)
        key = base64.b32decode(s)
        counter = int(time.time() // 30)
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        off = digest[-1] & 0x0F
        code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1000000
        return f"{code:06d}"

    def _perform_auth_login(self, page) -> None:
        """Auto-fill form / OAuth2 / SAML login + TOTP step before BFS crawl."""
        if not self.login_url and not (self.username and self.password):
            return
        try:
            if self.login_url:
                page.goto(self.login_url, wait_until="load", timeout=self.timeout_ms)
            if self.username:
                for sel in ("input[name='username']", "input[name='email']", "input[type='email']", "input[name='user']", "input[type='text']"):
                    el = page.query_selector(sel)
                    if el and el.is_visible():
                        el.fill(self.username)
                        break
            if self.password:
                pw_el = page.query_selector("input[type='password']")
                if pw_el and pw_el.is_visible():
                    pw_el.fill(self.password)
            sub_el = page.query_selector("button[type='submit'], input[type='submit'], button:has-text('Sign in'), button:has-text('Log in')")
            if sub_el and sub_el.is_visible():
                sub_el.click(timeout=5000)
                try:
                    page.wait_for_load_state("networkidle", timeout=5000)
                except Exception:
                    pass
            if self.totp_secret:
                totp = self._generate_totp(self.totp_secret)
                otp_el = page.query_selector("input[name*='otp' i], input[name*='totp' i], input[name*='code' i], input[autocomplete='one-time-code']")
                if otp_el and totp:
                    otp_el.fill(totp)
                    btn = page.query_selector("button[type='submit'], input[type='submit']")
                    if btn:
                        btn.click(timeout=5000)
                        try:
                            page.wait_for_load_state("networkidle", timeout=5000)
                        except Exception:
                            pass
        except Exception:
            pass

    def _extract_page_forms(self, page, current_url: str):
        """Scrape DOM + open Shadow-DOM form elements and input parameters."""
        try:
            forms_info = page.evaluate("""() => {
                const walkAll = (root, sel, out = []) => {
                    root.querySelectorAll(sel).forEach(el => out.push(el));
                    root.querySelectorAll('*').forEach(el => {
                        const sr = el.shadowRoot || el.__artexShadowRoot;
                        if (sr) walkAll(sr, sel, out);
                    });
                    return out;
                };
                const results = [];
                walkAll(document, 'form').forEach((f, idx) => {
                    const inputs = [];
                    walkAll(f, 'input, select, textarea').forEach(input => {
                        inputs.push({
                            name: input.getAttribute('name') || input.getAttribute('id') || '',
                            type: input.getAttribute('type') || input.tagName.toLowerCase(),
                            value: input.value || input.getAttribute('placeholder') || ''
                        });
                    });
                    results.push({
                        form_index: idx,
                        id: f.getAttribute('id') || '',
                        name: f.getAttribute('name') || '',
                        action: f.getAttribute('action') || '',
                        method: (f.getAttribute('method') || 'GET').toUpperCase(),
                        inputs: inputs
                    });
                });
                return results;
            }""")
            for f in forms_info:
                action_url = urljoin(current_url, f["action"]) if f["action"] else current_url
                f["resolved_action"] = action_url
                self.forms.append(f)
        except Exception:
            pass

    def _extract_interactive_links(self, page, current_url: str) -> list:
        """Find links `<a href>` across light DOM and nested shadowRoot trees."""
        discovered = set()
        try:
            hrefs = page.evaluate("""() => {
                const walkLinks = (root, out = []) => {
                    root.querySelectorAll('a[href]').forEach(a => out.push(a.getAttribute('href')));
                    root.querySelectorAll('*').forEach(el => {
                        const sr = el.shadowRoot || el.__artexShadowRoot;
                        if (sr) walkLinks(sr, out);
                    });
                    return out;
                };
                return walkLinks(document);
            }""")
            for h in hrefs:
                if not h:
                    continue
                if h.startswith("javascript:") or h.startswith("mailto:") or h.startswith("tel:"):
                    continue
                resolved = urljoin(current_url, h)
                normalized = normalize_url(resolved)
                if is_same_origin(self.entry_url, normalized):
                    discovered.add(normalized)
        except Exception:
            pass
        return list(discovered)

    def _enqueue_url(self, frontier, u: str, next_depth: int):
        if u in self.visited_urls:
            return False
        if self.frontier_pattern_max > 0:
            p = urlparse(u)
            canon = re.sub(r'/[0-9a-fA-F]{8,}(?=/|$)', '/{hex}', p.path or '/')
            canon = re.sub(r'/\d+(?=/|$)', '/{id}', canon)
            qkeys = '&'.join(sorted(k.split('=', 1)[0] for k in (p.query or '').split('&') if k))
            pkey = f"{canon}?{qkeys}"
            cnt = self._pattern_counts.get(pkey, 0)
            if cnt >= self.frontier_pattern_max:
                return False
            self._pattern_counts[pkey] = cnt + 1
        self.visited_urls.add(u)
        frontier.append((u, next_depth))
        return True

    def _stealth_pause(self, page_index: int):
        """Apply unified stealth RPS + jitter pacing across both Playwright and urllib fallback."""
        if self.stealth_mode == "off" or self.stealth_max_rps <= 0:
            return
        if page_index <= 1 and self._last_req_ts <= 0.0:
            self._last_req_ts = time.monotonic()
            return
        base_sleep = 1.0 / max(0.05, self.stealth_max_rps)
        jmult = random.uniform(0.7, 1.0 + max(30, self.stealth_jitter_pct) / 100.0)
        target_interval = min(10.0, base_sleep * jmult)
        now = time.monotonic()
        elapsed = max(0.0, now - self._last_req_ts) if self._last_req_ts > 0 else 0.0
        rem = target_interval - elapsed
        if rem > 0:
            time.sleep(rem)
        self._last_req_ts = time.monotonic()

    def _build_manifest(self, page_count: int, engine: str = "playwright") -> dict:
        meta = {
            "max_depth": self.max_depth,
            "max_pages": self.max_pages,
            "pages_visited": page_count,
            "proxy_configured": bool(self.proxy),
            "proxy_server": self.proxy or "",
        }
        if engine != "playwright":
            meta["engine"] = engine
        return {
            "target": self.entry_url,
            "crawl_metadata": meta,
            "summary": {
                "total_routes_discovered": len(self.discovered_routes),
                "total_api_endpoints": len(self.discovered_endpoints),
                "total_forms_extracted": len(self.forms),
                "total_cookies": len(self.auth_artifacts["cookies"]),
                "total_jwt_tokens": len(self.auth_artifacts["jwt_tokens"]),
                "total_network_requests": len(self.network_log),
            },
            "discovered_routes": self.discovered_routes,
            "discovered_endpoints": list(self.discovered_endpoints.values()),
            "forms": self.forms,
            "auth_artifacts": self.auth_artifacts,
            "network_requests": self.network_log[:200],
        }

    def _flush_checkpoint(self, page_count: int, engine: str = "playwright", force: bool = False):
        if not self.out_json_path:
            return
        if not force and (page_count <= 0 or page_count % 15 != 0):
            return
        try:
            out_abs = os.path.abspath(self.out_json_path)
            os.makedirs(os.path.dirname(out_abs), exist_ok=True)
            tmp_path = out_abs + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self._build_manifest(page_count, engine=engine), f, indent=2)
            os.replace(tmp_path, out_abs)
        except Exception:
            pass

    def _run_urllib_fallback(self) -> dict:
        """Fallback lightweight HTTP crawler when Playwright browser is not installed."""
        import urllib.request
        from html.parser import HTMLParser

        class SimpleLinkParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.links = []
                self.forms = []
                self.current_form = None

            def handle_starttag(self, tag, attrs):
                attrs_dict = dict(attrs)
                if tag == "a" and "href" in attrs_dict:
                    self.links.append(attrs_dict["href"])
                elif tag == "form":
                    self.current_form = {
                        "action": attrs_dict.get("action", ""),
                        "method": attrs_dict.get("method", "GET").upper(),
                        "inputs": []
                    }
                elif tag in ["input", "textarea", "select"] and self.current_form is not None:
                    self.current_form["inputs"].append({
                        "name": attrs_dict.get("name") or attrs_dict.get("id") or "",
                        "type": attrs_dict.get("type") or tag
                    })

            def handle_endtag(self, tag):
                if tag == "form" and self.current_form is not None:
                    self.forms.append(self.current_form)
                    self.current_form = None

        frontier = deque([(self.entry_url, 0)])
        self.visited_urls.add(self.entry_url)
        page_count = 0

        while frontier and (self.max_pages <= 0 or page_count < self.max_pages) and not self._stop_requested:
            current_url, depth = frontier.popleft()
            page_count += 1
            self._stealth_pause(page_count)
            self.discovered_routes.append({
                "url": current_url,
                "title": "Fallback Crawl",
                "depth": depth
            })

            try:
                import urllib.error as _uerr
                hdrs = {"User-Agent": self.user_agent}
                body = ""
                for attempt in range(4):
                    try:
                        req = urllib.request.Request(current_url, headers=hdrs, method="GET")
                        with _guarded_urlopen(
                            req,
                            timeout=5,
                            method="GET",
                            allow_internal=_guard_allow_internal(),
                            skip_dns=bool(self.proxy),
                            proxy=self.proxy,
                        ) as resp:
                            body = resp.read().decode("utf-8", errors="replace")
                        break
                    except _uerr.HTTPError as he:
                        if he.code == 429 and attempt < 3:
                            wait_sec = min(15.0, (self.stealth_backoff_min_ms / 1000.0) * (2 ** attempt))
                            time.sleep(wait_sec)
                            continue
                        if he.code == 401:
                            sys.stderr.write(f"[-] Fallback HTTP 401 unauthorized on {current_url}\n")
                        break

                if body:
                    # Extract JWT tokens
                    for tok in extract_jwt_tokens(body):
                        if tok not in self.auth_artifacts["jwt_tokens"]:
                            self.auth_artifacts["jwt_tokens"].append(tok)

                    # Parse HTML
                    parser = SimpleLinkParser()
                    parser.feed(body)

                    for form in parser.forms:
                        form_action = urljoin(current_url, form["action"]) if form["action"] else current_url
                        self.forms.append({
                            "action": form_action,
                            "method": form["method"],
                            "inputs": form["inputs"],
                            "page_url": current_url
                        })
                        self.discovered_endpoints[form_action] = {
                            "method": form["method"],
                            "url": form_action,
                            "parameters": [inp["name"] for inp in form["inputs"] if inp["name"]]
                        }

                    if self.max_depth <= 0 or depth < self.max_depth:
                        for link in parser.links:
                            resolved = normalize_url(urljoin(current_url, link))
                            if is_same_origin(self.entry_url, resolved):
                                self._enqueue_url(frontier, resolved, depth + 1)
            except Exception as e:
                sys.stderr.write(f"[-] Fallback error fetching {current_url}: {e}\n")
            self._flush_checkpoint(page_count, engine="fallback_urllib")

        self._flush_checkpoint(page_count, engine="fallback_urllib", force=True)
        return self._build_manifest(page_count, engine="fallback_urllib")

    def run(self) -> dict:
        """Execute autonomous BFS crawl."""
        if not HAS_PLAYWRIGHT:
            return self._run_urllib_fallback()

        frontier = deque([(self.entry_url, 0)])
        self.visited_urls.add(self.entry_url)

        with sync_playwright() as pw:
            launch_args = ["--disable-dev-shm-usage"]
            browser = launch_browser(pw, headless=self.headless, extra_args=launch_args)

            context_opts = {
                "user_agent": self.user_agent,
                "ignore_https_errors": bool(self.proxy or os.environ.get("ARTEX_PW_IGNORE_HTTPS_ERRORS") == "1"),
                "viewport": {"width": 1280, "height": 800}
            }
            if self.proxy:
                p = urlparse(self.proxy)
                if p.hostname:
                    srv = f"{p.scheme}://{p.hostname}:{p.port}" if p.port else f"{p.scheme}://{p.hostname}"
                    pcfg = {"server": srv}
                    if p.username is not None:
                        pcfg["username"] = p.username
                    if p.password is not None:
                        pcfg["password"] = p.password
                    context_opts["proxy"] = pcfg
                else:
                    context_opts["proxy"] = {"server": self.proxy}
            if self.storage_state and os.path.exists(self.storage_state):
                context_opts["storage_state"] = self.storage_state

            context = browser.new_context(**context_opts)
            _enforce_program_profile(self.entry_url, method="GET", allow_internal=_guard_allow_internal(), skip_dns=bool(self.proxy))

            def _ssrf_route_guard(route, request):
                try:
                    u_req = request.url or ""
                    if u_req.startswith(("http://", "https://", "ws://", "wss://")):
                        _enforce_program_profile(u_req, method=request.method, allowed_schemes={"http", "https", "ws", "wss"}, allow_internal=_guard_allow_internal(), skip_dns=bool(self.proxy))
                except Exception:
                    route.abort()
                    return
                route.continue_()

            context.route("**/*", _ssrf_route_guard)
            context.add_init_script("""() => {
                const origAttach = Element.prototype.attachShadow;
                Element.prototype.attachShadow = function(init) {
                    const sr = origAttach.apply(this, arguments);
                    try { this.__artexShadowRoot = sr; } catch (e) {}
                    return sr;
                };
            }""")
            page = context.new_page()

            # Attach request listeners + bounded session-refresh guard (cooldown >=10s & max attempts cap)
            page.on("request", self._intercept_request)
            self._perform_auth_login(page)

            def _on_response_auth_check(resp):
                if self.auth_lockout_guard and resp.status == 423:
                    self._auth_locked = True
                    return
                if resp.status != 401 or self._auth_locked or not is_same_origin(self.entry_url, resp.url):
                    return
                if self.login_url and resp.url.rstrip("/") == self.login_url.rstrip("/"):
                    return
                now = time.monotonic()
                if self._auth_in_flight or self._auth_relogin_count >= self.max_auth_retries:
                    return
                if self._last_auth_relogin_at > 0 and (now - self._last_auth_relogin_at) < 10.0:
                    return
                self._auth_in_flight = True
                self._auth_relogin_count += 1
                self._last_auth_relogin_at = now
                try:
                    self._perform_auth_login(page)
                finally:
                    self._auth_in_flight = False

            page.on("response", _on_response_auth_check)

            page_count = 0
            while frontier and (self.max_pages <= 0 or page_count < self.max_pages) and not self._stop_requested:
                current_url, depth = frontier.popleft()
                page_count += 1
                self._stealth_pause(page_count)
                max_lbl = "unlimited" if self.max_pages <= 0 else str(self.max_pages)
                sys.stderr.write(f"[*] [{page_count}/{max_lbl}] [depth={depth}] Visiting: {current_url}\n")

                try:
                    page.goto(current_url, wait_until="load", timeout=self.timeout_ms)
                    # Allow client-side JS / hydration to settle
                    try:
                        page.wait_for_load_state("networkidle", timeout=5000)
                    except PlaywrightTimeoutError:
                        pass

                    title = page.title()
                    final_url = normalize_url(page.url)
                    self.discovered_routes.append({
                        "url": final_url,
                        "depth": depth,
                        "title": title,
                        "timestamp": time.time()
                    })

                    # Extract forms & storage
                    self._extract_page_forms(page, final_url)
                    self._extract_storage_state(page)

                    # Extract DOM links if depth limit not reached
                    if self.max_depth <= 0 or depth < self.max_depth:
                        links = self._extract_interactive_links(page, final_url)
                        for link in links:
                            self._enqueue_url(frontier, link, depth + 1)

                        # Attempt to click non-link interactive buttons (including inside closed shadow DOM) to surface SPA routes
                        shadow_btn_count = page.evaluate("""() => {
                            const out = [];
                            const walk = (root) => {
                                root.querySelectorAll("button, [role='button'], .nav-item").forEach(b => out.push(b));
                                root.querySelectorAll("*").forEach(el => {
                                    const sr = el.shadowRoot || el.__artexShadowRoot;
                                    if (sr) walk(sr);
                                });
                            };
                            walk(document);
                            let clicked = 0;
                            for (const b of out.slice(0, 8)) {
                                try {
                                    const style = window.getComputedStyle(b);
                                    if (style && style.display !== 'none' && style.visibility !== 'hidden' && !b.disabled) {
                                        if (b.getRootNode() !== document) { b.click(); clicked++; }
                                    }
                                } catch (e) {}
                            }
                            return clicked;
                        }""")
                        if shadow_btn_count:
                            time.sleep(0.25)
                            after_shadow_url = normalize_url(page.url)
                            if is_same_origin(self.entry_url, after_shadow_url):
                                self._enqueue_url(frontier, after_shadow_url, depth + 1)

                        buttons = page.query_selector_all("button, [role='button'], .nav-item")
                        for btn in buttons[:8]:  # Limit clicks per page to prevent infinite re-renders
                            try:
                                if btn.is_visible() and btn.is_enabled():
                                    btn.click(timeout=1500)
                                    time.sleep(0.3)
                                    after_click_url = normalize_url(page.url)
                                    if is_same_origin(self.entry_url, after_click_url):
                                        self._enqueue_url(frontier, after_click_url, depth + 1)
                            except Exception:
                                continue

                except Exception as e:
                    sys.stderr.write(f"[-] Error navigating to {current_url}: {e}\n")
                self._flush_checkpoint(page_count, engine="playwright")

            # Extract cookies from context
            try:
                cookies = context.cookies()
                self.auth_artifacts["cookies"] = cookies
                for c in cookies:
                    val = c.get("value", "")
                    for tok in extract_jwt_tokens(val):
                        if tok not in self.auth_artifacts["jwt_tokens"]:
                            self.auth_artifacts["jwt_tokens"].append(tok)
            except Exception:
                pass

            browser.close()

        manifest = {
            "target": self.entry_url,
            "crawl_metadata": {
                "max_depth": self.max_depth,
                "max_pages": self.max_pages,
                "pages_visited": page_count,
                "proxy_configured": bool(self.proxy),
                "proxy_server": self.proxy or ""
            },
            "summary": {
                "total_routes_discovered": len(self.discovered_routes),
                "total_api_endpoints": len(self.discovered_endpoints),
                "total_forms_extracted": len(self.forms),
                "total_cookies": len(self.auth_artifacts["cookies"]),
                "total_jwt_tokens": len(self.auth_artifacts["jwt_tokens"]),
                "total_network_requests": len(self.network_log)
            },
            "discovered_routes": self.discovered_routes,
            "discovered_endpoints": list(self.discovered_endpoints.values()),
            "forms": self.forms,
            "auth_artifacts": self.auth_artifacts,
            "network_requests": self.network_log[:200]  # Cap recorded requests in manifest
        }
        return manifest

def main():
    parser = argparse.ArgumentParser(description="ARTEX Autonomous Playwright SPA Crawler")
    parser.add_argument("--url", required=True, help="Target URL to crawl")
    parser.add_argument("--depth", type=int, default=None, help="Max crawl depth (0 = unlimited, default: ARTEX_CRAWLER_MAX_DEPTH or 3)")
    parser.add_argument("--max-pages", type=int, default=None, help="Max pages to visit (default: ARTEX_CRAWLER_MAX_PAGES or 25)")
    parser.add_argument("--proxy", default=None, help="Upstream HTTP proxy (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--storage-state", default=None, help="Path to storage state JSON file")
    parser.add_argument("--timeout", type=int, default=30000, help="Navigation timeout in ms (default: 30000)")
    parser.add_argument("--headless", action="store_true", default=True, help="Run browser in headless mode")
    parser.add_argument("--no-headless", action="store_false", dest="headless", help="Run browser with visible UI")
    parser.add_argument("--login-url", default="", help="Optional login/SSO entry URL before crawling")
    parser.add_argument("--username", default="", help="Optional username/email for form auth")
    parser.add_argument("--password", default="", help="Optional password for form auth")
    parser.add_argument("--totp-secret", default="", help="Optional Base32 TOTP secret for MFA")
    parser.add_argument("--out-json", default="./crawl_manifest.json", help="Path to save crawl manifest JSON")

    args = parser.parse_args()

    crawler = SPACrawler(
        entry_url=args.url,
        depth=args.depth,
        max_pages=args.max_pages,
        proxy=args.proxy,
        storage_state=args.storage_state,
        timeout_ms=args.timeout,
        headless=args.headless,
        login_url=args.login_url,
        username=args.username,
        password=args.password,
        totp_secret=args.totp_secret,
    )
    crawler.out_json_path = args.out_json

    def _on_signal(_signum, _frame):
        crawler._stop_requested = True
        crawler._flush_checkpoint(len(crawler.discovered_routes), force=True)

    for _sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if _sig is not None:
            try:
                signal.signal(_sig, _on_signal)
            except Exception:
                pass

    manifest = crawler.run()

    out_path = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    sys.stderr.write(f"[+] Crawl complete. Manifest written to {out_path}\n")
    print(json.dumps(manifest["summary"], indent=2))

if __name__ == "__main__":
    main()
