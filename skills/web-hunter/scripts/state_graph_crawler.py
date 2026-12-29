#!/usr/bin/env python3
"""
skills/web-hunter/scripts/state_graph_crawler.py
Industrial-grade Directed State-Space Graph Crawler for Modern SPAs (React, Next.js, Vue, Angular)
Models application as a directed state-transition graph G = (V, E) where:
  - V: Structural DOM hash states + active URL/route + session state indicators
  - E: Interactive non-destructive user actions (clicks, submits, selects, tab changes)

Hardened against 4 critical traps:
  1. Destructive action blacklist (prevents session wipe via logout/delete)
  2. DOM hash normalizer with structural tag skeleton & state limits (anti-state-explosion)
  3. Dynamic XHR/Fetch network interception (maps UI states to backend APIs)
  4. Client-side route extraction (HTML5 History pushState & SPA hash routing)
"""

import argparse
import hashlib
import json
import os
import random
import re
import signal
import sys
import time
import urllib.error
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_url as _guard_url,
    guarded_urlopen as _guarded_urlopen,
    enforce_program_profile as _enforce_program_profile,
    resolve_truncate_limit as _resolve_truncate_limit,
    scale_timeout as _scale_timeout,
)

try:
    from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

# Trap 1: Destructive Action Blacklist - never log out; gate business mutations by ARTEX_PROGRAM_EXPLOITATION_MODE
SESSION_LOGOUT_PATTERNS = re.compile(r"(log\s*out|sign\s*out)", re.IGNORECASE)
DESTRUCTIVE_PATTERNS = re.compile(
    r"(log\s*out|sign\s*out|delete|destroy|revoke|leave|cancel\s*sub|deactivate|remove|purge|wipe|terminate)",
    re.IGNORECASE
)

# Attributes to strip for structural DOM normalization (Trap 2)
VOLATILE_ATTR_PATTERN = re.compile(
    r'\s+(?:class|style|id|data-reactid|data-react-checksum|data-v-[a-f0-9]+|data-c-[a-f0-9]+|aria-describedby|aria-controls)="[^"]*"',
    re.IGNORECASE
)
DYNAMIC_CLASS_HASH = re.compile(r'\b(?:css|sc|chakra|styled|jsx)-[a-zA-Z0-9_\-]+\b')
RELATIVE_TIMESTAMP_PATTERN = re.compile(r'\b\d+\s+(?:seconds?|minutes?|hours?|days?|months?|years?)\s+ago\b', re.IGNORECASE)
DATE_TIME_PATTERN = re.compile(r'\b\d{4}-\d{2}-\d{2}(?:T|\s+)\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b')

MAX_STATES_PER_ORIGIN = 50
MAX_TRANSITION_DEPTH = 5


def _resolve_default_max_states() -> int:
    """Resolve default state cap from ARTEX_CRAWLER_MAX_PAGES (0 = unlimited, fallback 50)."""
    raw = os.environ.get("ARTEX_CRAWLER_MAX_PAGES")
    if raw is not None and str(raw).strip() != "":
        try:
            n = int(str(raw).strip())
            if n >= 0:
                return n
        except Exception:
            pass
    return MAX_STATES_PER_ORIGIN


def _resolve_default_max_depth() -> int:
    """Resolve default transition depth from ARTEX_CRAWLER_MAX_DEPTH (0 = unlimited)."""
    raw = os.environ.get("ARTEX_CRAWLER_MAX_DEPTH")
    if raw is not None and str(raw).strip() != "":
        try:
            n = int(str(raw).strip())
            if n >= 0:
                return n
        except Exception:
            pass
    return MAX_TRANSITION_DEPTH


def _should_disable_chromium_sandbox() -> bool:
    if os.environ.get("ARTEX_ALLOW_UNSANDBOXED_CHROMIUM") == "1":
        return True
    geteuid = getattr(os, "geteuid", None)
    return callable(geteuid) and geteuid() == 0


def _normalize_crawl_url(raw_url: str) -> str:
    """Preserve SPA hash routes (#/ or #!/), strip empty or anchor-only fragments."""
    raw = (raw_url or "").strip()
    if "#" in raw:
        base, frag = raw.split("#", 1)
        if frag.startswith("/") or frag.startswith("!/"):
            return raw
        return base
    return raw


def launch_browser(pw, headless=True, extra_args=None, proxy=None):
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

    launch_kw = {"headless": headless, "args": args}
    if proxy:
        p = urlparse(proxy)
        if p.hostname:
            srv = f"{p.scheme}://{p.hostname}:{p.port}" if p.port else f"{p.scheme}://{p.hostname}"
            pcfg = {"server": srv}
            if p.username is not None:
                pcfg["username"] = p.username
            if p.password is not None:
                pcfg["password"] = p.password
            launch_kw["proxy"] = pcfg
        else:
            launch_kw["proxy"] = {"server": proxy}
    try:
        return pw.chromium.launch(channel="chrome", **launch_kw)
    except Exception:
        pass
    try:
        return pw.chromium.launch(**launch_kw)
    except Exception:
        pass

    candidates = [
        os.environ.get("CHROME_BIN", ""),
        os.environ.get("CHROMIUM_PATH", ""),
        os.environ.get("BROWSER_PATH", ""),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium-browser",
        "/usr/bin/chromium",
    ]
    import shutil
    for bin_name in ["google-chrome", "google-chrome-stable", "chromium-browser", "chromium"]:
        p = shutil.which(bin_name)
        if p and p not in candidates:
            candidates.append(p)

    for c in candidates:
        if c and os.path.exists(c):
            try:
                return pw.chromium.launch(executable_path=c, headless=headless, args=args)
            except Exception:
                continue

    raise RuntimeError("No suitable Chromium/Chrome executable found on system.")


class StructuralDOMNormalizer:
    """Normalizes dynamic HTML to a deterministic structural tag skeleton (Trap 2)."""

    @staticmethod
    def normalize(html: str) -> str:
        if not html:
            return ""
        # Strip script, style, svg, noscript blocks completely
        cleaned = re.sub(r'<(script|style|svg|noscript)\b[^>]*>[\s\S]*?<\/\1>', '', html, flags=re.IGNORECASE)
        # Strip HTML comments
        cleaned = re.sub(r'<!--[\s\S]*?-->', '', cleaned)
        # Strip volatile attributes (classes with dynamic hashes, styles, ids, react/vue data IDs)
        cleaned = VOLATILE_ATTR_PATTERN.sub('', cleaned)
        # Replace relative timestamps & date patterns
        cleaned = RELATIVE_TIMESTAMP_PATTERN.sub('[TIMESTAMP]', cleaned)
        cleaned = DATE_TIME_PATTERN.sub('[DATETIME]', cleaned)
        # Collapse all text nodes into token count buckets to ignore dynamic text variations
        def replace_text(match):
            text = match.group(1).strip()
            if not text:
                return "><"
            token_count = len(text.split())
            return f">[T_{min(token_count, 10)}]<"

        cleaned = re.sub(r'>([^<]+)<', replace_text, cleaned)
        # Normalize whitespace
        cleaned = re.sub(r'\s+', ' ', cleaned).strip()
        return cleaned

    @staticmethod
    def compute_dom_hash(normalized_html: str, route_path: str) -> str:
        """Compute stable SHA-256 fingerprint for state node V."""
        digest = hashlib.sha256()
        digest.update(route_path.encode('utf-8'))
        digest.update(b"::")
        digest.update(normalized_html.encode('utf-8'))
        return digest.hexdigest()[:16]


class StateGraphCrawler:
    def __init__(self, start_url: str, cookies: list = None, storage_origins: list = None, headers: dict = None,
                 max_states: int | None = None, max_depth: int | None = None,
                 headless: bool = True, login_url: str = "", username: str = "", password: str = "", totp_secret: str = "",
                 proxy: str = "", output_path: str = "", exploitation_mode: str = ""):
        self.start_url = _normalize_crawl_url(start_url)
        parsed = urlparse(self.start_url)
        self.base_origin = f"{parsed.scheme}://{parsed.netloc}"
        self.cookies = cookies or []
        self.storage_origins = storage_origins or []
        merged_headers = {}
        for env_k in ("ARTEX_EXTRA_HEADERS", "ARTEX_STATE_GRAPH_AUTH_HEADERS"):
            raw_h = (os.environ.get(env_k) or "").strip()
            if raw_h.startswith("{"):
                try:
                    loaded_h = json.loads(raw_h)
                    if isinstance(loaded_h, dict):
                        merged_headers.update({str(k): str(v) for k, v in loaded_h.items()})
                except Exception:
                    pass
        if isinstance(headers, dict):
            merged_headers.update({str(k): str(v) for k, v in headers.items()})
        self.headers = merged_headers
        self.exploitation_mode = (exploitation_mode or os.environ.get("ARTEX_PROGRAM_EXPLOITATION_MODE") or "").strip().lower()
        if max_states is None:
            self.max_states = _resolve_default_max_states()
        else:
            self.max_states = max(0, int(max_states))
        if max_depth is None:
            self.max_depth = _resolve_default_max_depth()
        else:
            self.max_depth = max(0, int(max_depth))
        try:
            self.frontier_pattern_max = max(0, int(os.environ.get("ARTEX_FRONTIER_PATTERN_MAX") or (12 if self.max_states == 0 else 0)))
        except Exception:
            self.frontier_pattern_max = 12 if self.max_states == 0 else 0
        self._pattern_counts = {}
        self.headless = headless
        self.login_url = (login_url or "").strip()
        self.username = username or ""
        self.password = password or ""
        self.totp_secret = (totp_secret or "").strip()
        self.proxy = (proxy or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or "").strip()
        self.output_path = (output_path or "").strip()
        self._stop_requested = False

        # Stealth pacing configuration (monotonic parity with ARTEX CapabilityProfile)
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
            self.stealth_backoff_min_ms = max(250, int(os.environ.get("ARTEX_STEALTH_BACKOFF_MIN_MS") or 1000))
        except Exception:
            self.stealth_backoff_min_ms = 1000
        try:
            self.stealth_backoff_max_ms = max(self.stealth_backoff_min_ms, int(os.environ.get("ARTEX_STEALTH_BACKOFF_MAX_MS") or 15000))
        except Exception:
            self.stealth_backoff_max_ms = 15000
        self._last_req_ts = 0.0

        # Graph Data Structures G = (V, E)
        self.nodes = {}  # state_id -> dict(state_info)
        self.edges = []  # list of dict(from_state, to_state, action_type, selector, label, destructive)
        self.discovered_apis = []  # captured XHR/Fetch calls mapped to state
        self.discovered_forms = []
        self.dom_taint_findings = []
        self.visited_states = set()

    def _under_state_cap(self) -> bool:
        return self.max_states <= 0 or len(self.nodes) < self.max_states

    def _within_depth(self, depth: int) -> bool:
        return self.max_depth <= 0 or depth <= self.max_depth

    def _enqueue_bfs(self, queue, visited_set, url_str: str, next_depth: int, max_visited_mult: int = 1) -> bool:
        url_str = _normalize_crawl_url(url_str)
        if url_str in visited_set:
            return False
        if self.max_states > 0:
            cap = self.max_states * max_visited_mult
            if max_visited_mult == 1 and len(self.nodes) >= self.max_states:
                return False
            if max_visited_mult > 1 and len(visited_set) >= cap:
                return False
        if self.frontier_pattern_max > 0:
            p = urlparse(url_str)
            canon = re.sub(r'/[0-9a-fA-F]{8,}(?=/|$)', '/{hex}', p.path or '/')
            canon = re.sub(r'/\d+(?=/|$)', '/{id}', canon)
            qkeys = '&'.join(sorted(k.split('=', 1)[0] for k in (p.query or '').split('&') if k))
            pkey = f"{canon}?{qkeys}"
            cnt = self._pattern_counts.get(pkey, 0)
            if cnt >= self.frontier_pattern_max:
                return False
            self._pattern_counts[pkey] = cnt + 1
        visited_set.add(url_str)
        queue.append((url_str, next_depth))
        return True

    def _stealth_pause(self, first_request: bool = False):
        """Enforce stealth RPS + jitter delay without shrinking crawler state budgets."""
        if self.stealth_mode == "off" or self.stealth_max_rps <= 0:
            return
        if first_request and self._last_req_ts <= 0.0:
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

    def _stealth_backoff_429(self, attempt: int, headers=None):
        delay_ms = min(self.stealth_backoff_max_ms, self.stealth_backoff_min_ms * (2 ** max(0, attempt)))
        if headers:
            ra = headers.get("Retry-After") or headers.get("retry-after")
            if ra:
                try:
                    delay_ms = max(delay_ms, min(int(float(str(ra).strip()) * 1000), self.stealth_backoff_max_ms))
                except Exception:
                    pass
        jitter = random.uniform(0.85, 1.25)
        time.sleep(min(30.0, (delay_ms * jitter) / 1000.0))

    def _flush_checkpoint(self, force: bool = False):
        """Atomically persist discovered state_graph checkpoint to output_path."""
        if not self.output_path:
            return
        if not force and len(self.nodes) % 10 != 0:
            return
        try:
            out_abs = os.path.abspath(self.output_path)
            out_dir = os.path.dirname(out_abs)
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            tmp_path = out_abs + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self._format_graph_result(), f, indent=2)
            os.replace(tmp_path, out_abs)
        except Exception:
            pass

    def is_destructive_action(self, label: str, selector: str = "", action_url: str = "") -> bool:
        """Check if action matches destructive patterns; unlock business mutations in maximum_destructive mode while always preserving session login."""
        combined = f"{label} {selector} {action_url}".lower()
        if SESSION_LOGOUT_PATTERNS.search(combined):
            return True
        eff_mode = self.exploitation_mode or os.environ.get("ARTEX_PROGRAM_EXPLOITATION_MODE", "").strip().lower()
        if eff_mode == "maximum_destructive":
            return False
        return bool(DESTRUCTIVE_PATTERNS.search(combined))

    def run(self) -> dict:
        if not HAS_PLAYWRIGHT:
            return self._run_urllib_fallback()

        with sync_playwright() as pw:
            browser = launch_browser(pw, headless=self.headless, proxy=self.proxy)
            context = browser.new_context(
                ignore_https_errors=(bool(self.proxy) or os.environ.get("ARTEX_PW_IGNORE_HTTPS_ERRORS") == "1"),
                user_agent=(os.environ.get("ARTEX_OPSEC_USER_AGENT") or "").strip() or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            )
            _enforce_program_profile(self.start_url, method="GET", allow_internal=_guard_allow_internal(), skip_dns=bool(self.proxy))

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

            if self.cookies:
                context.add_cookies(self.cookies)
            if self.headers:
                context.set_extra_http_headers(self.headers)
            ls_script = """() => {
                const origAttach = Element.prototype.attachShadow;
                Element.prototype.attachShadow = function(init) {
                    const sr = origAttach.apply(this, arguments);
                    try { this.__artexShadowRoot = sr; } catch (e) {}
                    return sr;
                };
                try {
                    window.__artexDomTaintEvents = window.__artexDomTaintEvents || [];
                    const logTaint = (sink, val) => {
                        try {
                            const s = String(val == null ? '' : val).slice(0, 240);
                            const srcMatch =
                                (location.search && location.search.length > 1 && s.includes(decodeURIComponent(location.search.slice(1)))) ||
                                (location.hash && location.hash.length > 1 && s.includes(location.hash.slice(1))) ||
                                (document.referrer && s.includes(document.referrer)) ||
                                (window.name && window.name.length > 2 && s.includes(window.name));
                            if (srcMatch || /artex|javascript:|<script|onerror=/i.test(s)) {
                                if (window.__artexDomTaintEvents.length < 100) {
                                    window.__artexDomTaintEvents.push({
                                        sink,
                                        sample: s,
                                        url: location.href,
                                        source_matched: Boolean(srcMatch)
                                    });
                                }
                            }
                        } catch (e) {}
                    };
                    const origEval = window.eval;
                    window.eval = function(code) { logTaint('eval', code); return origEval.apply(this, arguments); };
                    const origDocWrite = Document.prototype.write;
                    Document.prototype.write = function(...args) { logTaint('document.write', args.join('')); return origDocWrite.apply(this, args); };
                    const ihDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
                    if (ihDesc && ihDesc.set) {
                        Object.defineProperty(Element.prototype, 'innerHTML', {
                            configurable: true,
                            enumerable: ihDesc.enumerable,
                            get: ihDesc.get,
                            set(v) { logTaint('innerHTML', v); return ihDesc.set.call(this, v); }
                        });
                    }
                    const origInsertAdj = Element.prototype.insertAdjacentHTML;
                    if (origInsertAdj) {
                        Element.prototype.insertAdjacentHTML = function(pos, html) {
                            logTaint('insertAdjacentHTML', html);
                            return origInsertAdj.apply(this, arguments);
                        };
                    }
                    const origSetTimeout = window.setTimeout;
                    window.setTimeout = function(fn, ...rest) {
                        if (typeof fn === 'string') logTaint('setTimeout_str', fn);
                        return origSetTimeout.apply(this, [fn, ...rest]);
                    };
                } catch (e) {}
            }"""
            context.add_init_script(ls_script)
            if self.storage_origins:
                origins_json = json.dumps(self.storage_origins)
                context.add_init_script(f"""() => {{
                    const origins = {origins_json};
                    for (const o of origins) {{
                        if (window.location.origin === o.origin && Array.isArray(o.localStorage)) {{
                            for (const kv of o.localStorage) {{
                                try {{ localStorage.setItem(kv.name, kv.value); }} catch (e) {{}}
                            }}
                        }}
                    }}
                }}""")

            page = context.new_page()

            if self.login_url and self.username:
                try:
                    _enforce_program_profile(self.login_url, method="GET", allow_internal=_guard_allow_internal(), skip_dns=bool(self.proxy))
                    page.goto(self.login_url, wait_until="domcontentloaded", timeout=15000)
                    u_sel = page.locator("input[type='email'], input[name*='user' i], input[name*='login' i], input[type='text']").first
                    p_sel = page.locator("input[type='password']").first
                    if u_sel.count() > 0 and p_sel.count() > 0:
                        u_sel.fill(self.username)
                        p_sel.fill(self.password)
                        sub = page.locator("button[type='submit'], input[type='submit']").first
                        if sub.count() > 0:
                            sub.click(timeout=5000)
                        else:
                            p_sel.press("Enter")
                        page.wait_for_timeout(1200)
                    if self.totp_secret:
                        import base64 as _b64, hmac as _hmac, hashlib as _hl, struct as _st
                        sec = re.sub(r"[^A-Z2-7]", "", self.totp_secret.upper())
                        sec += "=" * ((8 - len(sec) % 8) % 8)
                        digest = _hmac.new(_b64.b32decode(sec), _st.pack(">Q", int(time.time() // 30)), _hl.sha1).digest()
                        off = digest[-1] & 0x0F
                        otp = f"{((_st.unpack('>I', digest[off:off+4])[0] & 0x7FFFFFFF) % 1000000):06d}"
                        otp_sel = page.locator("input[name*='otp' i], input[name*='totp' i], input[name*='code' i]").first
                        if otp_sel.count() > 0:
                            otp_sel.fill(otp)
                            otp_sel.press("Enter")
                            page.wait_for_timeout(1000)
                except Exception:
                    pass

            # Dynamic Network Interception (Trap 3 / API discovery)
            current_state_holder = {"state_id": "initial"}

            def on_request(request):
                url = request.url
                resource_type = request.resource_type
                if resource_type in ["xhr", "fetch", "websocket"]:
                    parsed = urlparse(url)
                    # Filter static assets
                    if not re.search(r'\.(png|jpg|jpeg|gif|css|svg|woff2?|ico)$', parsed.path, re.IGNORECASE):
                        trunc_lim = _resolve_truncate_limit(1024)
                        pdata = request.post_data
                        if pdata and trunc_lim > 0:
                            pdata = pdata[:trunc_lim]
                        api_entry = {
                            "state_id": current_state_holder["state_id"],
                            "method": request.method,
                            "url": url,
                            "resource_type": resource_type,
                            "headers": {k: v for k, v in request.headers.items() if k.lower() not in ["cookie", "authorization"]},
                            "post_data": pdata if pdata else None,
                            "timestamp": time.time()
                        }
                        self.discovered_apis.append(api_entry)

            page.on("request", on_request)

            try:
                page.goto(self.start_url, wait_until="networkidle", timeout=30000)
            except Exception as e:
                try:
                    page.goto(self.start_url, wait_until="domcontentloaded", timeout=15000)
                except Exception as inner_e:
                    browser.close()
                    return {"error": f"Failed to load start URL: {inner_e}", "states": [], "edges": [], "apis": []}

            # State space exploration queue: (current_url, depth)
            queue = deque([(self.start_url, 0)])
            visited_urls = {self.start_url}

            while queue and self._under_state_cap() and not self._stop_requested:
                curr_target, depth = queue.popleft()
                if not self._within_depth(depth):
                    continue

                try:
                    self._stealth_pause(first_request=(len(self.nodes) == 0))
                    if page.url != curr_target:
                        try:
                            page.goto(curr_target, wait_until="networkidle", timeout=15000)
                        except Exception:
                            page.goto(curr_target, wait_until="domcontentloaded", timeout=10000)
                    page.wait_for_timeout(400)
                    html_content = page.content()
                    norm_dom = StructuralDOMNormalizer.normalize(html_content)
                    curr_url = page.url
                    parsed_curr = urlparse(curr_url)
                    route_path = parsed_curr.path + (f"#{parsed_curr.fragment}" if parsed_curr.fragment else "")
                    state_id = f"state_{StructuralDOMNormalizer.compute_dom_hash(norm_dom, route_path)}"

                    current_state_holder["state_id"] = state_id

                    if state_id not in self.nodes:
                        self.nodes[state_id] = {
                            "state_id": state_id,
                            "url": curr_url,
                            "route_path": route_path,
                            "depth": depth,
                            "dom_hash": state_id.replace("state_", ""),
                            "title": page.title(),
                            "discovered_at": time.time()
                        }
                        self._flush_checkpoint()

                    self.visited_states.add(state_id)

                    # Extract interactive elements including open and closed shadowRoot components
                    shadow_links = page.evaluate("""() => {
                        const out = [];
                        const walk = (root) => {
                            root.querySelectorAll('a[href]').forEach(a => out.push(a.getAttribute('href')));
                            root.querySelectorAll('*').forEach(el => {
                                const sr = el.shadowRoot || el.__artexShadowRoot;
                                if (sr) walk(sr);
                            });
                        };
                        walk(document);
                        return out;
                    }""")
                    for shref in (shadow_links or []):
                        if not shref or shref.startswith("javascript:") or shref.startswith("mailto:"):
                            continue
                        full_href = urljoin(curr_url, shref)
                        p_href = urlparse(full_href)
                        if f"{p_href.scheme}://{p_href.netloc}" == self.base_origin:
                            self._enqueue_bfs(queue, visited_urls, full_href, depth + 1, 1)

                    # Trigger safe non-destructive clickable controls inside closed shadow DOM as well
                    page.evaluate("""(blockedReSrc) => {
                        const blocked = new RegExp(blockedReSrc, 'i');
                        const walk = (root) => {
                            root.querySelectorAll("*").forEach(el => {
                                const sr = el.shadowRoot || el.__artexShadowRoot;
                                if (sr) {
                                    sr.querySelectorAll("button, [role='button'], [role='tab']").forEach(btn => {
                                        const lbl = (btn.innerText || btn.getAttribute('aria-label') || '').trim();
                                        if (!blocked.test(lbl) && !btn.disabled) {
                                            try { btn.click(); } catch (e) {}
                                        }
                                    });
                                    walk(sr);
                                }
                            });
                        };
                        walk(document);
                    }""", DESTRUCTIVE_PATTERNS.pattern)

                    # Discover forms and auto-submit safe search/filter forms to surface SPA API calls
                    try:
                        dom_forms = page.evaluate("""() => {
                            const forms = [];
                            document.querySelectorAll('form').forEach(f => {
                                const inputs = [];
                                f.querySelectorAll('input, select, textarea').forEach(inp => {
                                    inputs.push({name: inp.name || inp.id || '', type: inp.type || inp.tagName.toLowerCase()});
                                });
                                forms.push({
                                    action: f.getAttribute('action') || '',
                                    method: (f.getAttribute('method') || 'GET').toUpperCase(),
                                    inputs: inputs
                                });
                            });
                            return forms;
                        }""")
                        for df in (dom_forms or []):
                            if df not in self.discovered_forms:
                                self.discovered_forms.append(df)
                    except Exception:
                        pass

                    interactive_elements = page.query_selector_all(
                        "button, a[href], input[type='submit'], input[type='button'], [role='button'], [role='tab']"
                    )

                    active_state_id = state_id
                    active_url = curr_url
                    for el in interactive_elements[:30]:
                        try:
                            if not el.is_visible():
                                continue

                            tag = el.evaluate("e => e.tagName.toLowerCase()")
                            role_attr = (el.get_attribute("role") or "").lower()
                            text = (el.inner_text() or "").strip()
                            aria_label = el.get_attribute("aria-label") or ""
                            href = el.get_attribute("href") or ""
                            label = text or aria_label or href or tag

                            # Trap 1: Check Destructive Action
                            if self.is_destructive_action(label, tag, href):
                                self.edges.append({
                                    "from_state": active_state_id,
                                    "to_state": "TERMINAL_BLOCKED",
                                    "action": "CLICK",
                                    "label": label,
                                    "destructive": True,
                                    "traversed": False
                                })
                                continue

                            # For anchor links within same origin, queue if unvisited
                            if tag == "a" and href:
                                full_href = urljoin(active_url, href)
                                p_href = urlparse(full_href)
                                if f"{p_href.scheme}://{p_href.netloc}" == self.base_origin:
                                    self.edges.append({
                                        "from_state": active_state_id,
                                        "to_state": "PENDING_NAVIGATION",
                                        "action": "NAVIGATE",
                                        "label": label,
                                        "target_url": full_href,
                                        "destructive": False,
                                        "traversed": True
                                    })
                                    # Don't immediately renavigate, let BFS manage queue
                                    self._enqueue_bfs(queue, visited_urls, full_href, depth + 1, 1)
                                continue

                            # For buttons / tabs / ARIA controls: perform non-destructive interaction
                            if tag in ["button", "input"] or role_attr in ("button", "tab", "menuitem", "link"):
                                before_dom = StructuralDOMNormalizer.normalize(page.content())
                                try:
                                    self._stealth_pause(first_request=False)
                                    el.click(timeout=1000)
                                    page.wait_for_timeout(300)
                                    after_html = page.content()
                                    after_dom = StructuralDOMNormalizer.normalize(after_html)
                                    after_url = page.url
                                    parsed_after = urlparse(after_url)
                                    after_route = parsed_after.path + (f"#{parsed_after.fragment}" if parsed_after.fragment else "")

                                    if before_dom != after_dom or active_url != after_url:
                                        next_state_id = f"state_{StructuralDOMNormalizer.compute_dom_hash(after_dom, after_route)}"
                                        if next_state_id not in self.nodes and self._under_state_cap():
                                            self.nodes[next_state_id] = {
                                                "state_id": next_state_id,
                                                "url": after_url,
                                                "route_path": after_route,
                                                "depth": depth + 1,
                                                "dom_hash": next_state_id.replace("state_", ""),
                                                "title": page.title(),
                                                "discovered_at": time.time()
                                            }
                                        if f"{parsed_after.scheme}://{parsed_after.netloc}" == self.base_origin:
                                            self._enqueue_bfs(queue, visited_urls, after_url, depth + 1, 1)
                                        self.edges.append({
                                            "from_state": active_state_id,
                                            "to_state": next_state_id,
                                            "action": "CLICK",
                                            "label": label,
                                            "destructive": False,
                                            "traversed": True
                                        })
                                        route_changed = _normalize_crawl_url(after_url) != _normalize_crawl_url(active_url)
                                        active_state_id = next_state_id
                                        active_url = after_url
                                        current_state_holder["state_id"] = next_state_id
                                        if route_changed:
                                            break
                                except Exception:
                                    pass
                        except Exception:
                            continue

                    try:
                        taints = page.evaluate("() => window.__artexDomTaintEvents || []")
                        for te in (taints or []):
                            if te not in self.dom_taint_findings:
                                self.dom_taint_findings.append(te)
                    except Exception:
                        pass

                except Exception as loop_e:
                    pass

            browser.close()

        return self._format_graph_result()

    def _run_urllib_fallback(self) -> dict:
        """Real bounded HTTP/HTML fallback crawler when Playwright is unavailable (no simulated dummy nodes)."""
        import ipaddress
        import socket
        import urllib.request
        from html.parser import HTMLParser

        class _HTMLStateParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.links = []
                self.forms = []
                self.title = ""
                self._in_title = False
                self._cur_form = None

            def handle_starttag(self, tag, attrs):
                ad = dict(attrs)
                if tag == "title":
                    self._in_title = True
                elif tag == "a" and ad.get("href"):
                    self.links.append((ad.get("href"), ad.get("aria-label") or ad.get("href")))
                elif tag == "form":
                    self._cur_form = {
                        "action": ad.get("action", ""),
                        "method": (ad.get("method") or "GET").upper(),
                        "inputs": [],
                    }
                elif tag in ("input", "textarea", "select") and self._cur_form is not None:
                    self._cur_form["inputs"].append({
                        "name": ad.get("name") or ad.get("id") or "",
                        "type": ad.get("type") or tag,
                    })

            def handle_endtag(self, tag):
                if tag == "title":
                    self._in_title = False
                elif tag == "form" and self._cur_form is not None:
                    self.forms.append(self._cur_form)
                    self._cur_form = None

            def handle_data(self, data):
                if self._in_title:
                    self.title += data

        def _ssrf_ok(raw_u: str):
            _enforce_program_profile(raw_u, method="GET", allow_internal=_guard_allow_internal(), skip_dns=bool(self.proxy))
            _guard_url(raw_u, allow_internal=_guard_allow_internal(), skip_dns=bool(self.proxy))

        api_re = re.compile(r"""["'](/api/[^"'\s<>]{1,120}|/v[1-9]/[^"'\s<>]{1,120})["']""")
        queue = deque([(self.start_url, 0)])
        visited = {self.start_url}
        last_err = None

        while queue and self._under_state_cap() and not self._stop_requested:
            curr_url, depth = queue.popleft()
            if not self._within_depth(depth):
                continue
            html = None
            for attempt in range(4):
                try:
                    _ssrf_ok(curr_url)
                    self._stealth_pause(first_request=(len(self.nodes) == 0 and attempt == 0))
                    hdrs = {"User-Agent": (os.environ.get("ARTEX_OPSEC_USER_AGENT") or "").strip() or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}
                    hdrs.update(self.headers)
                    if self.cookies:
                        hdrs.setdefault("Cookie", "; ".join(f"{c.get('name')}={c.get('value')}" for c in self.cookies if c.get("name")))
                    req = urllib.request.Request(curr_url, headers=hdrs, method="GET")
                    with _guarded_urlopen(
                        req,
                        timeout=8,
                        method="GET",
                        allow_internal=_guard_allow_internal(),
                        skip_dns=bool(self.proxy),
                        proxy=self.proxy,
                    ) as resp:
                        html = resp.read(524288).decode("utf-8", errors="replace")
                    break
                except urllib.error.HTTPError as he:
                    if he.code == 429 and attempt < 3:
                        self._stealth_backoff_429(attempt, getattr(he, "headers", None))
                        continue
                    if he.code == 401:
                        last_err = f"HTTP 401 unauthorized on {curr_url}"
                        break
                    last_err = str(he)
                    break
                except Exception as exc:
                    last_err = str(exc)
                    break
            if html is None:
                continue

            parser = _HTMLStateParser()
            parser.feed(html)
            norm = StructuralDOMNormalizer.normalize(html)
            p_curr = urlparse(curr_url)
            rpath = p_curr.path + (f"#{p_curr.fragment}" if p_curr.fragment else "")
            if not rpath:
                rpath = "/"
            sid = f"state_{StructuralDOMNormalizer.compute_dom_hash(norm, rpath)}"
            self.nodes[sid] = {
                "state_id": sid,
                "url": curr_url,
                "route_path": rpath,
                "depth": depth,
                "dom_hash": sid.replace("state_", ""),
                "title": parser.title.strip() or rpath,
                "discovered_at": time.time(),
            }
            self._flush_checkpoint()
            for frm in parser.forms:
                frm["state_id"] = sid
                frm["url"] = urljoin(curr_url, frm["action"]) if frm["action"] else curr_url
                self.discovered_forms.append(frm)
            for m_ep in api_re.findall(html):
                self.discovered_apis.append({
                    "state_id": sid,
                    "method": "GET",
                    "url": urljoin(curr_url, m_ep),
                    "resource_type": "script_hint",
                    "headers": {},
                    "post_data": None,
                    "timestamp": time.time(),
                })
            for href, label in parser.links:
                if not href or href.startswith(("javascript:", "mailto:", "tel:")):
                    continue
                if self.is_destructive_action(label, "a", href):
                    self.edges.append({
                        "from_state": sid,
                        "to_state": "TERMINAL_BLOCKED",
                        "action": "CLICK",
                        "label": label,
                        "destructive": True,
                        "traversed": False,
                    })
                    continue
                full = urljoin(curr_url, href)
                pu = urlparse(full)
                if f"{pu.scheme}://{pu.netloc}" == self.base_origin:
                    self.edges.append({
                        "from_state": sid,
                        "to_state": "PENDING_NAVIGATION",
                        "action": "NAVIGATE",
                        "label": label,
                        "target_url": full,
                        "destructive": False,
                        "traversed": True,
                    })
                    self._enqueue_bfs(queue, visited, full, depth + 1, 2)

        res = self._format_graph_result()
        res["engine"] = "urllib_fallback"
        if not self.nodes and last_err:
            res["error"] = last_err
        return res

    def _format_graph_result(self) -> dict:
        # Group APIs by endpoint & method
        unique_apis = {}
        for api in self.discovered_apis:
            key = f"{api['method']}:{api['url']}"
            if key not in unique_apis:
                unique_apis[key] = api

        return {
            "target": self.start_url,
            "total_states": len(self.nodes),
            "total_transitions": len(self.edges),
            "total_api_endpoints": len(unique_apis),
            "states": list(self.nodes.values()),
            "edges": self.edges,
            "api_endpoints": list(unique_apis.values()),
            "forms": self.discovered_forms,
            "dom_taint_findings": self.dom_taint_findings,
            "destructive_edges_blocked": [e for e in self.edges if e.get("destructive")]
        }


def main():
    parser = argparse.ArgumentParser(description="ARTEX State-Space Graph Crawler for Modern SPAs")
    parser.add_argument("--url", required=True, help="Target URL to begin state graph exploration")
    parser.add_argument("--cookies", help="JSON string or file path containing auth cookies")
    parser.add_argument("--headers", default="", help="Optional JSON string or file path of extra HTTP headers")
    parser.add_argument("--exploitation-mode", default="", help="Exploitation mode (e.g. maximum_destructive)")
    parser.add_argument("--max-states", type=int, default=None, help="Max unique states to explore (0 = unlimited, default: ARTEX_CRAWLER_MAX_PAGES or 50)")
    parser.add_argument("--max-depth", type=int, default=None, help="Max transition depth (0 = unlimited, default: ARTEX_CRAWLER_MAX_DEPTH or 5)")
    parser.add_argument("--output", default="state_graph.json", help="Path to write state graph JSON output")
    parser.add_argument("--headless", action=argparse.BooleanOptionalAction, default=True, help="Run browser in headless mode (use --no-headless to disable)")
    parser.add_argument("--login-url", default="", help="Optional login page URL for authenticated crawling")
    parser.add_argument("--username", default="", help="Optional login username")
    parser.add_argument("--password", default="", help="Optional login password")
    parser.add_argument("--totp-secret", default="", help="Optional Base32 TOTP secret")
    parser.add_argument("--proxy", default="", help="Optional HTTP/SOCKS proxy URL")

    args = parser.parse_args()

    extra_headers = {}
    if args.headers:
        raw_hdr_obj = None
        if os.path.exists(args.headers):
            with open(args.headers, "r", encoding="utf-8") as hf:
                raw_hdr_obj = json.load(hf)
        else:
            try:
                raw_hdr_obj = json.loads(args.headers)
            except Exception:
                raw_hdr_obj = None
        if isinstance(raw_hdr_obj, dict):
            extra_headers = {str(k): str(v) for k, v in raw_hdr_obj.items()}

    cookies_list = []
    storage_origins = []
    if args.cookies:
        raw_cookie_data = None
        if os.path.exists(args.cookies):
            with open(args.cookies, "r", encoding="utf-8") as f:
                raw_cookie_data = json.load(f)
        else:
            try:
                raw_cookie_data = json.loads(args.cookies)
            except Exception:
                raw_cookie_data = None
        if isinstance(raw_cookie_data, dict):
            cookies_list = raw_cookie_data.get("cookies") or []
            storage_origins = raw_cookie_data.get("origins") or []
        elif isinstance(raw_cookie_data, list):
            cookies_list = raw_cookie_data

    crawler = StateGraphCrawler(
        start_url=args.url,
        cookies=cookies_list,
        storage_origins=storage_origins,
        headers=extra_headers,
        max_states=args.max_states,
        max_depth=args.max_depth,
        headless=args.headless,
        login_url=args.login_url,
        username=args.username,
        password=args.password,
        totp_secret=args.totp_secret,
        proxy=args.proxy,
        output_path=args.output,
        exploitation_mode=args.exploitation_mode,
    )

    def _on_signal(_signum, _frame):
        crawler._stop_requested = True
        crawler._flush_checkpoint(force=True)

    for _sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if _sig is not None:
            try:
                signal.signal(_sig, _on_signal)
            except Exception:
                pass

    result = crawler.run()
    crawler._flush_checkpoint(force=True)
    out_dir = os.path.dirname(os.path.abspath(args.output))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(json.dumps({
        "status": "error" if (result.get("error") and result.get("total_states", 0) == 0) else "success",
        "output_file": args.output,
        "total_states": result.get("total_states", len(result.get("states") or [])),
        "total_transitions": result.get("total_transitions", len(result.get("edges") or [])),
        "total_api_endpoints": result.get("total_api_endpoints", len(result.get("api_endpoints") or [])),
        "destructive_edges_blocked": len(result.get("destructive_edges_blocked") or []),
        **({"error": result["error"]} if result.get("error") else {}),
    }))


if __name__ == "__main__":
    main()
