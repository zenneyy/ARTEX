#!/usr/bin/env python3
# skills/web-hunter/scripts/spa_crawler.py
# Autonomous SPA Crawler & Dynamic Route Extractor using Playwright
# Target: Modern client-side Single-Page Applications (React, Vue, Angular, Next.js)

import argparse
import json
import os
import re
import sys
import time
from urllib.parse import urljoin, urlparse, urldefrag
from collections import deque
try:
    from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

def normalize_url(url: str) -> str:
    """Strip fragment and normalize trailing slash."""
    url, _ = urldefrag(url)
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
    def __init__(self, entry_url: str, depth: int = 3, max_pages: int = 25, 
                 proxy: str = None, storage_state: str = None, 
                 timeout_ms: int = 30000, headless: bool = True,
                 user_agent: str = None):
        self.entry_url = normalize_url(entry_url)
        self.max_depth = depth
        self.max_pages = max_pages
        self.proxy = proxy
        self.storage_state = storage_state
        self.timeout_ms = timeout_ms
        self.headless = headless
        self.user_agent = user_agent or (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36 ARTEX-Hunter/1.0"
        )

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

    def _extract_page_forms(self, page, current_url: str):
        """Scrape DOM form elements and input parameters."""
        try:
            forms_info = page.evaluate("""() => {
                const results = [];
                const forms = document.querySelectorAll('form');
                forms.forEach((f, idx) => {
                    const inputs = [];
                    f.querySelectorAll('input, select, textarea').forEach(input => {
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
        """Find links `<a href>` and buttons on the page."""
        discovered = set()
        try:
            hrefs = page.evaluate("""() => {
                const links = [];
                document.querySelectorAll('a[href]').forEach(a => {
                    links.push(a.getAttribute('href'));
                });
                return links;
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

        while frontier and page_count < self.max_pages:
            current_url, depth = frontier.popleft()
            page_count += 1
            self.discovered_routes.append({
                "url": current_url,
                "title": "Fallback Crawl",
                "depth": depth
            })

            try:
                req = urllib.request.Request(current_url, headers={"User-Agent": self.user_agent})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    body = resp.read().decode("utf-8", errors="replace")
                    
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

                    if depth < self.max_depth:
                        for link in parser.links:
                            resolved = normalize_url(urljoin(current_url, link))
                            if is_same_origin(self.entry_url, resolved) and resolved not in self.visited_urls:
                                self.visited_urls.add(resolved)
                                frontier.append((resolved, depth + 1))
            except Exception as e:
                sys.stderr.write(f"[-] Fallback error fetching {current_url}: {e}\n")

        manifest = {
            "target": self.entry_url,
            "crawl_metadata": {
                "max_depth": self.max_depth,
                "max_pages": self.max_pages,
                "pages_visited": page_count,
                "proxy_configured": bool(self.proxy),
                "proxy_server": self.proxy or "",
                "engine": "fallback_urllib"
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
            "network_requests": self.network_log
        }
        return manifest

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
            page = context.new_page()

            # Attach request listeners
            page.on("request", self._intercept_request)

            page_count = 0
            while frontier and page_count < self.max_pages:
                current_url, depth = frontier.popleft()
                page_count += 1
                sys.stderr.write(f"[*] [{page_count}/{self.max_pages}] [depth={depth}] Visiting: {current_url}\n")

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
                    if depth < self.max_depth:
                        links = self._extract_interactive_links(page, final_url)
                        for link in links:
                            if link not in self.visited_urls:
                                self.visited_urls.add(link)
                                frontier.append((link, depth + 1))

                        # Attempt to click non-link interactive buttons to surface shadow SPA routes
                        buttons = page.query_selector_all("button, [role='button'], .nav-item")
                        for btn in buttons[:8]:  # Limit clicks per page to prevent infinite re-renders
                            try:
                                if btn.is_visible() and btn.is_enabled():
                                    btn.click(timeout=1500)
                                    time.sleep(0.3)
                                    after_click_url = normalize_url(page.url)
                                    if after_click_url not in self.visited_urls and is_same_origin(self.entry_url, after_click_url):
                                        self.visited_urls.add(after_click_url)
                                        frontier.append((after_click_url, depth + 1))
                            except Exception:
                                continue

                except Exception as e:
                    sys.stderr.write(f"[-] Error navigating to {current_url}: {e}\n")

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
    parser.add_argument("--depth", type=int, default=3, help="Max crawl depth (default: 3)")
    parser.add_argument("--max-pages", type=int, default=25, help="Max pages to visit (default: 25)")
    parser.add_argument("--proxy", default=None, help="Upstream HTTP proxy (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--storage-state", default=None, help="Path to storage state JSON file")
    parser.add_argument("--timeout", type=int, default=30000, help="Navigation timeout in ms (default: 30000)")
    parser.add_argument("--headless", action="store_true", default=True, help="Run browser in headless mode")
    parser.add_argument("--no-headless", action="store_false", dest="headless", help="Run browser with visible UI")
    parser.add_argument("--out-json", default="./crawl_manifest.json", help="Path to save crawl manifest JSON")

    args = parser.parse_args()

    crawler = SPACrawler(
        entry_url=args.url,
        depth=args.depth,
        max_pages=args.max_pages,
        proxy=args.proxy,
        storage_state=args.storage_state,
        timeout_ms=args.timeout,
        headless=args.headless
    )

    manifest = crawler.run()

    out_path = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    sys.stderr.write(f"[+] Crawl complete. Manifest written to {out_path}\n")
    print(json.dumps(manifest["summary"], indent=2))

if __name__ == "__main__":
    main()
