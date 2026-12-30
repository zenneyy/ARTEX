#!/usr/bin/env python3
"""
harvest_static.py <BASE_URL> <OUTDIR>

参考模板 — 非通用成品。执行前须按目标站点调整，常见改动：
  - extract_endpoints 正则（endpoint 方言）
  - webpack/Vite manifest 解析逻辑
  - 微前端 publicPath、重试策略

Static SPA bundle harvester. Framework-agnostic; tuned for webpack + Vite.
  1. Fetch entry HTML, collect script/module references.
  2. Parse the runtime chunk manifest(s) and download EVERY chunk (not just the
     ones in HTML), looping until no new chunk ids appear. Handles multiple
     micro-frontend runtimes, each with its own publicPath.
  3. Extract API endpoints and route paths from all downloaded JS.

Stdlib only. TLS verification is disabled (recon against self-signed/internal hosts).
"""
import argparse, hashlib, sys, os, re, ssl, json, threading, urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    check_ssrf_url as _guard_url,
    default_user_agent as _default_ua,
    enforce_program_profile as _enforce_program_profile,
    guarded_urlopen as _guarded_urlopen,
    insecure_tls_enabled as _insecure_tls_enabled,
    resolve_max_workers as _resolve_max_workers,
    scale_timeout as _scale_timeout,
)

def _build_ssl_context(insecure: bool = False):
    ctx = ssl.create_default_context()
    if insecure or _insecure_tls_enabled():
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


CTX = _build_ssl_context()
# Never embed product markers in User-Agent; honour RECON_UA / ARTEX_OPSEC_USER_AGENT.
UA = os.environ.get("RECON_UA") or _default_ua()

def fetch(url, binary=False):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with _guarded_urlopen(req, timeout=_scale_timeout(25), context=CTX, method="GET") as r:
            data = r.read()
            return (data if binary else data.decode("utf-8", "replace")), r.status
    except Exception as e:
        code = getattr(e, "code", 0)
        return "", code

def origin_of(u):
    p = urllib.parse.urlparse(u)
    return f"{p.scheme}://{p.netloc}"

# ---- chunk manifest parsing -------------------------------------------------
def matched_block(s, end_brace_idx):
    """Walk back from a '}' index to its matching '{' and return the object body."""
    depth = 0; j = end_brace_idx
    while j >= 0:
        if s[j] == '}': depth += 1
        elif s[j] == '{':
            depth -= 1
            if depth == 0: return s[j:end_brace_idx+1]
        j -= 1
    return ""

def parse_chunk_maps(js_text):
    """Return list of (publicPath_hint, {id: filename_or_hash}) for webpack, Vite,
    Next.js, Nuxt, and ES dynamic import manifests found in the text."""
    maps = []
    # publicPath hints in this file: .p="..."  or publicPath="..."
    pubs = re.findall(r'(?:\.p|publicPath)\s*=\s*"([^"]*)"', js_text)
    # Standard webpack numeric/string id->hash maps: {0:"deadbeef",1:"cafebabe"}[x]+".js"
    for m in re.finditer(r'\}\[[A-Za-z_$][\w$]*\]\s*\+\s*"\.(?:m?js)"', js_text):
        body = matched_block(js_text, m.start())
        pairs = re.findall(r'["\']?([A-Za-z0-9_.\-]+)["\']?\s*:\s*["\']([0-9a-fA-F]{6,20})["\']', body)
        if pairs:
            maps.append((pubs, dict(pairs)))
    # Next.js / webpack named+hashed chunk maps: ({0:"chunkA"}[e]||e)+"."+{0:"abc123"}[e]+".js"
    for m in re.finditer(
        r'\}\[[A-Za-z_$][\w$]*\]\s*(?:\|\|\s*[A-Za-z_$][\w$]*)?\s*\)?\s*\+\s*["\']\.["\']\s*\+\s*\{([^{}]+)\}\[[A-Za-z_$][\w$]*\]\s*\+\s*["\']\.(?:m?js)["\']',
        js_text,
    ):
        name_body = matched_block(js_text, m.start())
        hash_body = m.group(1)
        names = dict(re.findall(r'["\']?([A-Za-z0-9_.\-]+)["\']?\s*:\s*["\']([^"\']+)["\']', name_body))
        hashes = dict(re.findall(r'["\']?([A-Za-z0-9_.\-]+)["\']?\s*:\s*["\']([0-9a-fA-F]{6,20})["\']', hash_body))
        if hashes:
            resolved = {}
            for cid, h in hashes.items():
                nm = names.get(cid, cid)
                resolved[f"{nm}.{h}.js"] = "__raw__"
            maps.append((pubs, resolved))
    # Vite style: __vite__mapDeps map of "assets/xx.js"
    for fn in re.findall(r'["\'](assets/[^"\']+\.m?js)["\']', js_text):
        maps.append((["/"], {fn: "__raw__"}))
    # Next.js _buildManifest.js / _ssgManifest.js / _next/static/chunks/
    for fn in re.findall(r'["\'](/?(?:_next/static|static)/[^"\']+\.m?js)["\']', js_text):
        clean_fn = fn.lstrip("/")
        if clean_fn.startswith("static/"):
            maps.append((["/_next/", "/"], {clean_fn: "__raw__"}))
        else:
            maps.append((["/"], {clean_fn: "__raw__"}))
    # Nuxt /_nuxt/ chunks
    for fn in re.findall(r'["\'](/?_nuxt/[^"\']+\.m?js)["\']', js_text):
        maps.append((["/"], {fn.lstrip("/"): "__raw__"}))
    # ES dynamic import() chunks: import("./chunks/foo.js"), import('/assets/bar.mjs')
    for fn in re.findall(r'\bimport\s*\(\s*["\']([^"\']+\.(?:m?js|cjs)(?:\?[^"\']*)?)["\']\s*\)', js_text):
        maps.append((["__rel__"], {fn: "__raw__"}))
    return maps

def chunk_urls(base, js_text, source_url=None):
    """Yield absolute chunk URLs reconstructable from this file's manifest(s)."""
    origin = origin_of(base)
    rel_base = source_url or base
    out = set()
    for pubs, idmap in parse_chunk_maps(js_text):
        paths = pubs or ["/assets/", "/"]
        for cid, h in idmap.items():
            if h == "__raw__":
                fn = cid
                if "__rel__" in paths:
                    out.add(urllib.parse.urljoin(rel_base, fn))
                    continue
                if fn.startswith("http://") or fn.startswith("https://"):
                    out.add(fn)
                    continue
                for pp in paths:
                    if pp.startswith("http"):
                        prefix = pp.rstrip("/") + "/"
                        out.add(urllib.parse.urljoin(prefix, fn.lstrip("/")))
                    else:
                        prefix = pp if pp.startswith("/") else "/" + pp
                        if not prefix.endswith("/"):
                            prefix += "/"
                        out.add(urllib.parse.urljoin(origin + prefix, fn.lstrip("/")))
                continue
            if cid == "__vite__":
                out.add(urllib.parse.urljoin(origin + "/", h))
                continue
            for pp in paths:
                if pp.startswith("http"): bareorigin = ""; prefix = pp
                else: bareorigin = origin; prefix = pp if pp.startswith("/") else "/"+pp
                if not prefix.endswith("/"): prefix += "/"
                out.add(f"{bareorigin}{prefix}{cid}.{h}.js")
    return out

# ---- endpoint / route extraction -------------------------------------------
API_HINT = re.compile(r'/(?:api|rest|service|services|gateway|graphql|v\d|web|admin|backend|open)\b', re.I)
HIGH_VALUE_SINGLE_ROUTE = re.compile(
    r'^/(?:graphql|graphiql|playground|login|logout|signin|signup|register|upload|download|'
    r'token|oauth|oauth2|auth|sso|callback|metrics|prometheus|health|status|version|config|'
    r'settings|profile|users?|accounts?|search|export|import|proxy|redirect|debug|swagger|'
    r'openapi|docs|redoc|actuator|console|dashboard|internal|session|refresh|verify|reset|'
    r'forgot|2fa|mfa|otp|checkout|orders?|cart|pay|billing|invoice|webhook|ws|socket|rpc|'
    r'env|info|dump|trace|heapdump|mappings|beans)(?:$|[/?#])',
    re.I,
)
ASSET_EXT = re.compile(r'\.(js|mjs|cjs|css|png|jpe?g|svg|gif|woff2?|ttf|ico|map|json|mp4|webp)(\?|$)', re.I)

def extract_endpoints(js_text):
    paths = set()
    # quoted ('/...'), double-quoted, and backtick template paths
    for m in re.findall(r'''["'`](/[A-Za-z0-9_\-./{}$:]+)["'`]''', js_text):
        paths.add(m)
    # concatenation heads:  "/api/x/" + var
    for m in re.findall(r'''["'](/[A-Za-z0-9_\-./]+/)["']\s*\+''', js_text):
        paths.add(m)
    api, other = set(), set()
    for p in paths:
        if ASSET_EXT.search(p): continue
        is_high_single = bool(HIGH_VALUE_SINGLE_ROUTE.match(p))
        is_api = bool(API_HINT.search(p)) or is_high_single
        if p.count('/') < 2 and not is_api: continue
        (api if is_api else other).add(p)
    return api, other

def extract_routes(js_text):
    r = set()
    for key in ('path', 'to', 'redirect', 'href'):
        for m in re.findall(key + r'''\s*:\s*["'](/[A-Za-z0-9_\-/:]*)["']''', js_text):
            if not ASSET_EXT.search(m) and not API_HINT.search(m):
                r.add(m)
    return r

def _resolve_max_rounds(cli_val=None) -> int:
    if cli_val is not None:
        return max(1, int(cli_val))
    raw = (os.environ.get("ARTEX_HARVEST_MAX_ROUNDS") or "").strip()
    if raw:
        try:
            return max(1, int(raw))
        except Exception:
            pass
    return 32


# ---- main -------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Static SPA bundle harvester")
    ap.add_argument("base_url")
    ap.add_argument("outdir")
    ap.add_argument("--insecure", action="store_true", help="Allow self-signed/invalid TLS certificates")
    ap.add_argument("--max-rounds", type=int, default=None, help="Maximum manifest expansion rounds (default 32 or ARTEX_HARVEST_MAX_ROUNDS)")
    args = ap.parse_args()
    max_rounds = _resolve_max_rounds(args.max_rounds)
    global CTX
    CTX = _build_ssl_context(args.insecure)
    base, outdir = args.base_url, args.outdir
    if not base.startswith("http"): base = "https://" + base
    jsdir = os.path.join(outdir, "js"); os.makedirs(jsdir, exist_ok=True)

    print(f"[*] entry: {base}")
    html, status = fetch(base)
    with open(os.path.join(outdir, "index.html"), "w", encoding="utf-8", errors="replace") as fh:
        fh.write(html)
    origin = origin_of(base)

    # initial scripts from HTML (including Next.js _buildManifest/_next, Nuxt _nuxt, modulepreload, and inline import())
    srcs = set(re.findall(r'''<script[^>]+src=['"]([^'"]+\.(?:m?js|cjs)(?:\?[^'"]*)?)['"]''', html, re.I))
    srcs |= set(re.findall(r'''(?:src|href)=['"]([^'"]+\.(?:m?js|cjs)(?:\?[^'"]*)?)['"]''', html, re.I))
    seed = set(chunk_urls(base, html, source_url=base))
    for s in srcs:
        seed.add(s if s.startswith("http") else urllib.parse.urljoin(base, s))
    print(f"[*] {len(seed)} scripts referenced in HTML")

    have = {}  # url -> local path
    local_to_url = {}
    used_paths = set()
    dl_lock = threading.Lock()

    def _unique_js_path(url_str: str, base_fn: str) -> str:
        stem, ext = os.path.splitext(base_fn)
        cand = os.path.join(jsdir, base_fn)
        if cand not in used_paths and not os.path.exists(cand):
            return cand
        uhash = hashlib.sha256(url_str.encode("utf-8", errors="replace")).hexdigest()[:8]
        return os.path.join(jsdir, f"{stem}_{uhash}{ext}")

    def dl(url):
        fn = os.path.basename(urllib.parse.urlparse(url).path)
        if not fn.endswith((".js", ".mjs", ".cjs")): return None
        with dl_lock:
            if url in have:
                return have[url]
        data, st = fetch(url, binary=True)
        if st == 200 and data and not data[:15].lstrip().startswith(b"<"):
            with dl_lock:
                if url in have:
                    return have[url]
                lp = _unique_js_path(url, fn)
                used_paths.add(lp)
                have[url] = lp
                local_to_url[lp] = url
            with open(lp, "wb") as fh:
                fh.write(data)
            return lp
        return None

    with ThreadPoolExecutor(max_workers=_resolve_max_workers(20)) as ex:
        list(ex.map(dl, seed))

    # iteratively expand via chunk manifests (chunks reference more chunks)
    seen_urls = set(have.keys()); frontier = list(have.values())
    rounds = 0
    while frontier and rounds < max_rounds:
        rounds += 1
        new_urls = set()
        for lp in frontier:
            try:
                with open(lp, encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
            except Exception:
                continue
            for cu in chunk_urls(base, txt, source_url=local_to_url.get(lp, base)):
                if cu not in seen_urls: new_urls.add(cu)
        seen_urls |= new_urls
        if not new_urls: break
        print(f"[*] round {rounds}: {len(new_urls)} new chunk urls from manifest")
        before = set(have.values())
        with ThreadPoolExecutor(max_workers=_resolve_max_workers(24)) as ex:
            list(ex.map(dl, new_urls))
        frontier = [p for p in have.values() if p not in before]

    # retry-once any manifest chunk that 404'd (transient failures are real)
    all_manifest = set()
    for lp in list(have.values()):
        try:
            with open(lp, encoding="utf-8", errors="replace") as fh:
                all_manifest |= chunk_urls(base, fh.read(), source_url=local_to_url.get(lp, base))
        except Exception:
            pass
    missing = [u for u in all_manifest if u not in have]
    if missing:
        with ThreadPoolExecutor(max_workers=_resolve_max_workers(24)) as ex:
            list(ex.map(dl, missing))
        still = [u for u in all_manifest if u not in have]
        print(f"[*] manifest chunks: {len(all_manifest)} | downloaded {len(have)} | "
              f"unreachable {len(still)} (CSS-only / undeployed)")

    print(f"[+] total JS downloaded: {len(have)}")

    # extract from everything
    api, other, routes = set(), set(), set()
    for lp in have.values():
        try:
            with open(lp, encoding="utf-8", errors="replace") as fh:
                txt = fh.read()
        except Exception:
            continue
        a, o = extract_endpoints(txt); api |= a; other |= o
        routes |= extract_routes(txt)

    def dump(name, items):
        path = os.path.join(outdir, name)
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(sorted(items)))
        return path
    dump("api_static.txt", api)
    dump("paths_other.txt", other)
    dump("routes.txt", routes)
    dump("chunkmap.txt", sorted(os.path.basename(u) for u in all_manifest))

    print(f"[+] api endpoints: {len(api)}  (api_static.txt)")
    print(f"[+] other paths:   {len(other)} (paths_other.txt)")
    print(f"[+] route paths:   {len(routes)} (routes.txt)")
    print(f"[+] outdir: {outdir}")
    print("\n[next] reverse the 3 gate facts (see reference.md), fill config.json, "
          "then: node runtime_harvest.js config.json")

if __name__ == "__main__":
    main()
