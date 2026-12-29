#!/usr/bin/env python3
"""
extract_route_map.py <JSDIR> <OUTDIR>

Polyglot SPA router AST/object extractor for JS/TS bundles:
  - Tree-Sitter JS AST traversal (object literals, <Route path=...>, router.push/navigate)
  - Multi-framework patterns: Webpack routeMap {KEY:{name,link}}, Vue/Angular {path,name/component},
    React Router <Route path="...">, Next.js route manifests, and API route prefixes.

Writes route_map.json (compatible with build_perm_tree.py) and routes.txt (for CRSRuntime harvest).
"""
import glob
import json
import os
import re
import sys

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import resolve_max_js_bytes as _resolve_max_js_bytes  # noqa: E402

_TS_PARSER = None
_TS_INIT_DONE = False


def _get_ts_parser():
    global _TS_PARSER, _TS_INIT_DONE
    if _TS_INIT_DONE:
        return _TS_PARSER
    _TS_INIT_DONE = True
    try:
        import tree_sitter
        import tree_sitter_javascript
        _TS_PARSER = tree_sitter.Parser(tree_sitter.Language(tree_sitter_javascript.language()))
    except Exception:
        _TS_PARSER = None
    return _TS_PARSER


def _normalize_key(raw: str, idx: int) -> str:
    k = re.sub(r"[^A-Za-z0-9_]+", "_", (raw or "").strip("/")).strip("_").upper()
    return k or f"ROUTE_{idx}"


def _extract_tree_sitter(txt: str) -> dict:
    parser = _get_ts_parser()
    if parser is None:
        return {}
    try:
        src = txt.encode("utf-8", errors="replace")
        root = parser.parse(src).root_node
    except Exception:
        return {}

    def node_txt(n):
        return src[n.start_byte:n.end_byte].decode("utf-8", errors="replace")

    routes = {}
    idx = 0

    def walk(n):
        nonlocal idx
        nt = n.type
        if nt == "object":
            kv = {}
            for ch in n.children:
                if ch.type == "pair":
                    k_n = ch.child_by_field_name("key")
                    v_n = ch.child_by_field_name("value")
                    if k_n and v_n and v_n.type == "string":
                        k = node_txt(k_n).strip("\"'`")
                        v = node_txt(v_n).strip("\"'`")
                        kv[k] = v
            link = kv.get("link") or kv.get("path") or kv.get("url") or kv.get("to")
            if link and (link.startswith("/") or link.startswith("http")):
                idx += 1
                parent_key = ""
                if n.parent and n.parent.type == "pair":
                    pk = n.parent.child_by_field_name("key")
                    if pk:
                        parent_key = node_txt(pk).strip("\"'`")
                rname = kv.get("name") or kv.get("title") or kv.get("label") or parent_key or link
                key = parent_key if (parent_key and re.match(r"^[A-Z_][A-Z0-9_]*$", parent_key)) else _normalize_key(link, idx)
                routes[key] = {"name": rname, "link": link}
        elif nt in ("jsx_opening_element", "jsx_self_closing_element"):
            raw_el = node_txt(n)
            m = re.search(r'\bpath\s*=\s*["\'](/[^"\']+)["\']', raw_el)
            if m:
                idx += 1
                link = m.group(1)
                routes[_normalize_key(link, idx)] = {"name": link, "link": link}
        for ch in n.children:
            walk(ch)

    walk(root)
    return routes


def extract_routes_from_js(txt: str) -> dict:
    combined = {}
    # 1. Exact webpack routeMap KEY:{name:"...",link:"/path"} (preserves canonical alias keys)
    for k, n, l in re.findall(r'([A-Z_][A-Z0-9_]*):\{name:["\']([^"\']*)["\'],link:["\']([^"\']+)["\']', txt):
        combined[k] = {"name": n, "link": l}

    # 2. Vue Router / React Router / Angular object definitions
    idx = len(combined)
    for m in re.finditer(r'\{[^{}]{0,240}\b(?:path|link)\s*:\s*["\'](/[^"\'\s<>]{1,160})["\'][^{}]{0,240}\}', txt):
        blk = m.group(0)
        path_val = m.group(1)
        nm = re.search(r'\b(?:name|title|label)\s*:\s*["\']([^"\']+)["\']', blk)
        idx += 1
        key = _normalize_key(path_val, idx)
        combined.setdefault(key, {"name": nm.group(1) if nm else path_val, "link": path_val})

    # 3. Tree-Sitter JS AST extraction (parameterized by ARTEX_MAX_JS_BYTES; 0 = unlimited)
    max_js_bytes = _resolve_max_js_bytes(1_500_000)
    if max_js_bytes <= 0 or len(txt) <= max_js_bytes:
        for k, v in _extract_tree_sitter(txt).items():
            combined.setdefault(k, v)

    # 4. Router programmatic pushes & JSX <Route path="...">
    for m in re.finditer(r'(?:<Route\b[^>]*?\bpath=|router\.(?:push|replace)\(|navigate\()\s*["\'](/[^"\'\s<>]{1,160})["\']', txt):
        idx += 1
        link = m.group(1)
        combined.setdefault(_normalize_key(link, idx), {"name": link, "link": link})

    return combined


def main():
    if len(sys.argv) < 3:
        print("usage: extract_route_map.py <JSDIR> <OUTDIR>")
        sys.exit(1)
    jsdir, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)

    best = {}
    best_file = None
    merged_all = {}

    files = sorted(glob.glob(os.path.join(jsdir, "*.js")))
    if not files and os.path.isdir(jsdir):
        for root_d, _, fns in os.walk(jsdir):
            for fn in fns:
                if fn.endswith((".js", ".mjs", ".ts", ".tsx", ".jsx")):
                    files.append(os.path.join(root_d, fn))

    for fp in files:
        try:
            with open(fp, encoding="utf-8", errors="replace") as f:
                txt = f.read()
        except Exception:
            continue
        hits = extract_routes_from_js(txt)
        if len(hits) > len(best):
            best = hits
            best_file = fp
        for k, v in hits.items():
            merged_all.setdefault(k, v)

    if not merged_all:
        print("[!] no router or routeMap patterns found across JS bundles")
        sys.exit(1)

    out = os.path.join(outdir, "route_map.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(merged_all, f, ensure_ascii=False, indent=2)

    routes_txt = os.path.join(outdir, "routes.txt")
    unique_links = sorted({v["link"] for v in merged_all.values() if isinstance(v, dict) and v.get("link")})
    with open(routes_txt, "w", encoding="utf-8") as f:
        for link in unique_links:
            f.write(link + "\n")

    top_name = os.path.basename(best_file) if best_file else "bundles"
    print(f"[+] {len(merged_all)} routes (peak {len(best)} in {top_name}) -> {out}")


if __name__ == "__main__":
    main()
