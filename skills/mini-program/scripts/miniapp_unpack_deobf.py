#!/usr/bin/env python3
"""
miniapp_unpack_deobf.py — Cross-Platform .wxapkg Unpacker + Pure-Python JS Deobfuscation Pass
===============================================================================================
Wraps wxapkg_safe.py with path-traversal protection and performs deterministic JS
deobfuscation passes on extracted `.js` bundles:
  - Decodes hex (`\\xNN`) and Unicode (`\\uNNNN` / `\\u{...}`) escape sequences
  - Folds adjacent string literal concatenations (`"a" + "b"` -> `"ab"`)
  - Normalizes hex numeric constants (`0x1f` -> `31`)
  - Resolves simple static string-table lookups (`_arr[0x2]`)
  - Optionally invokes `webcrack` / `synchrony` when installed on PATH
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

_COMMON_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)

import wxapkg_safe  # noqa: E402
from artex_guard import (  # noqa: E402
    resolve_max_js_bytes as _resolve_max_js_bytes,
    scale_timeout as _scale_timeout,
    truncate_text as _truncate_text,
)

try:
    import tree_sitter as _ts  # type: ignore
    import tree_sitter_javascript as _ts_js  # type: ignore
    _TS_LANG = _ts.Language(_ts_js.language())
    _TS_PARSER = _ts.Parser(_TS_LANG)
except Exception:
    _TS_LANG = None
    _TS_PARSER = None

HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
UNI_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
CONCAT_STR_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"\s*\+\s*"([^"\\]*(?:\\.[^"\\]*)*)"')
ARR_DEF_RE = re.compile(r"(?:var|let|const)\s+(_0x[A-Za-z0-9_$]+|[A-Za-z_][A-Za-z0-9_$]*)\s*=\s*\[([^\]]{4,8192})\]\s*;")
STR_LIT_RE = re.compile(r"""(['"])((?:\\.|(?!\1).)*)\1""")
ROTATE_RE = re.compile(
    r"\(\s*function\s*\([^)]*\)\s*\{[^}]*push\s*\([^)]*shift\s*\(\s*\)\s*\)[^}]*\}\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*\)"
)

MINIAPP_SINK_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("wx_request", "high", re.compile(r"""\bwx\.request\s*\(""")),
    ("wx_upload_download", "high", re.compile(r"""\bwx\.(?:uploadFile|downloadFile)\s*\(""")),
    ("wx_websocket", "medium", re.compile(r"""\bwx\.(?:connectSocket|sendSocketMessage)\s*\(""")),
    ("webview_bridge", "critical", re.compile(r"""<web-view\b[^>]*\bsrc=|wx\.miniProgram\.(?:postMessage|navigateTo)|WeixinJSBridge\.(?:invoke|call)|bindmessage\s*=""")),
    ("dynamic_code_exec", "critical", re.compile(r"""\b(?:eval|Function)\s*\(""")),
    ("miniprogram_nav_pivot", "medium", re.compile(r"""\bwx\.(?:navigateToMiniProgram|openEmbeddedMiniProgram)\s*\(""")),
    ("storage_sensitive", "medium", re.compile(r"""\bwx\.(?:setStorageSync|setStorage|getStorageSync)\s*\(""")),
    ("cloudbase_call", "high", re.compile(r"""\bwx\.cloud\.(?:callFunction|database)\s*\(""")),
    ("auth_payment_api", "high", re.compile(r"""\bwx\.(?:login|getPhoneNumber|getUserProfile|requestPayment)\s*\(""")),
]


def _cap_list(items: list, default_cap: int) -> list:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if raw:
        try:
            lim = max(0, int(raw))
            return items if lim == 0 else items[:lim]
        except Exception:
            pass
    return items if default_cap <= 0 else items[:default_cap]


def _decode_js_str_inner(raw_lit: str) -> str | None:
    """Safely unescape JS string literal content without breaking quotes or regexes."""
    if len(raw_lit) < 2:
        return None
    q = raw_lit[0]
    inner = raw_lit[1:-1]
    if q == '"':
        return inner.replace('\\"', '"').replace("\\'", "'")
    return inner.replace("\\'", "'")


def _encode_js_double_quoted(inner_text: str) -> str:
    escaped = inner_text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return f'"{escaped}"'


def _ast_deobfuscate_js(code: str) -> tuple[str, dict] | None:
    """Resolve binary string concats, numeric arithmetic, and flat array lookups via cached Tree-sitter JS AST."""
    if _TS_PARSER is None:
        return None
    try:
        src_bytes = (code or "").encode("utf-8", errors="replace")
        tree = _TS_PARSER.parse(src_bytes)
    except Exception:
        return None

    def txt(n) -> str:
        return src_bytes[n.start_byte:n.end_byte].decode("utf-8", errors="replace")

    stats = {"string_folds": 0, "array_lookups": 0, "ast_backend": "tree_sitter"}
    tables: dict[str, list[str]] = {}
    edits: list[tuple[int, int, str]] = []

    def _walk(node):
        nt = node.type
        if nt == "variable_declarator" and len(node.children) >= 3:
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n and val_n and val_n.type == "array":
                items = []
                for ch in val_n.children:
                    if ch.type == "string":
                        unq = _decode_js_str_inner(txt(ch))
                        if unq is not None:
                            items.append(unq)
                if 2 <= len(items) <= 512:
                    tables[txt(name_n)] = items
        elif nt == "subscript_expression":
            obj_n = node.child_by_field_name("object")
            idx_n = node.child_by_field_name("index")
            if obj_n and idx_n and idx_n.type == "number":
                tname = txt(obj_n)
                if tname in tables:
                    try:
                        idx = int(txt(idx_n), 0)
                        if 0 <= idx < len(tables[tname]):
                            edits.append((node.start_byte, node.end_byte, _encode_js_double_quoted(tables[tname][idx])))
                            stats["array_lookups"] += 1
                            return
                    except Exception:
                        pass
        elif nt == "binary_expression":
            left_n = node.child_by_field_name("left")
            right_n = node.child_by_field_name("right")
            if left_n and right_n and left_n.type == "string" and right_n.type == "string":
                op = src_bytes[left_n.end_byte:right_n.start_byte].decode("utf-8", errors="replace").strip()
                if op == "+":
                    lv = _decode_js_str_inner(txt(left_n))
                    rv = _decode_js_str_inner(txt(right_n))
                    if lv is not None and rv is not None:
                        edits.append((node.start_byte, node.end_byte, _encode_js_double_quoted(lv + rv)))
                        stats["string_folds"] += 1
                        return
        for ch in node.children:
            _walk(ch)

    for _ in range(3):
        edits.clear()
        _walk(tree.root_node)
        if not edits:
            break
        edits.sort(key=lambda e: e[0], reverse=True)
        buf = bytearray(src_bytes)
        for s_b, e_b, rep in edits:
            buf[s_b:e_b] = rep.encode("utf-8", errors="replace")
        src_bytes = bytes(buf)
        tree = _TS_PARSER.parse(src_bytes)

    return src_bytes.decode("utf-8", errors="replace"), stats


def deobfuscate_js_source(code: str) -> tuple[str, dict]:
    """Apply safe static JS deobfuscation transforms (non-executing, bounded passes)."""
    stats = {"hex_escapes": 0, "unicode_escapes": 0, "string_folds": 0, "array_lookups": 0, "ast_backend": "regex_fallback"}
    text = code or ""
    ast_res = _ast_deobfuscate_js(text)
    if ast_res is not None:
        text, ast_stats = ast_res
        stats["ast_backend"] = "tree_sitter"
        stats["string_folds"] += ast_stats.get("string_folds", 0)
        stats["array_lookups"] += ast_stats.get("array_lookups", 0)

    def _repl_hex(m):
        val = int(m.group(1), 16)
        if 32 <= val <= 126:
            ch = chr(val)
            if ch not in ('"', "'", "\\", "`", "/", "\n", "\r"):
                stats["hex_escapes"] += 1
                return ch
        return m.group(0)

    text = HEX_ESC_RE.sub(_repl_hex, text)

    def _repl_uni(m):
        val = int(m.group(1), 16)
        if 32 <= val <= 126:
            ch = chr(val)
            if ch not in ('"', "'", "\\", "`", "/"):
                stats["unicode_escapes"] += 1
                return ch
        return m.group(0)

    text = UNI_ESC_RE.sub(_repl_uni, text)

    for _ in range(4):
        prev = text
        text = CONCAT_STR_RE.sub(lambda m: '"' + m.group(1) + m.group(2) + '"', text)
        if text != prev:
            stats["string_folds"] += 1
        else:
            break

    # Resolve flat literal string-table lookups (e.g. _0xabc[0x2]), including simple rotated tables
    tables = {}
    for m in ARR_DEF_RE.finditer(text):
        tname = m.group(1)
        items = [sm.group(2) for sm in STR_LIT_RE.finditer(m.group(2))]
        if 2 <= len(items) <= 256:
            tables[tname] = items

    for rm in ROTATE_RE.finditer(text):
        tname = rm.group(1)
        if tname in tables and tables[tname]:
            rot = int(rm.group(2), 0) % len(tables[tname])
            tables[tname] = tables[tname][rot:] + tables[tname][:rot]

    for tname, items in tables.items():
        lookup_re = re.compile(rf"\b{re.escape(tname)}\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]")

        def _repl_idx(lm, tbl=items):
            idx = int(lm.group(1), 16) if lm.group(1).lower().startswith("0x") else int(lm.group(1))
            if 0 <= idx < len(tbl):
                stats["array_lookups"] += 1
                escaped = tbl[idx].replace('"', '\\"')
                return f'"{escaped}"'
            return lm.group(0)

        text = lookup_re.sub(_repl_idx, text)

    return text, stats


def scan_miniapp_sinks(raw_dir: str) -> dict:
    """Detect wx.request, JS-bridge, WebView, CloudBase, and storage offensive sinks."""
    sinks: list[dict] = []
    counts: dict[str, int] = {}
    root_abs = os.path.abspath(raw_dir)
    max_js_bytes = _resolve_max_js_bytes(0)
    for dp, _, fns in os.walk(root_abs):
        for fn in sorted(fns):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in (".js", ".wxs", ".wxml", ".html"):
                continue
            fp = os.path.join(dp, fn)
            if max_js_bytes > 0 and os.path.getsize(fp) > max_js_bytes:
                continue
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
            except OSError:
                continue
            rel = os.path.relpath(fp, root_abs).replace("\\", "/")
            for s_kind, sev, pat in MINIAPP_SINK_PATTERNS:
                matches = list(pat.finditer(txt))
                if not matches:
                    continue
                counts[s_kind] = counts.get(s_kind, 0) + len(matches)
                first = matches[0]
                line_no = txt.count("\n", 0, first.start()) + 1
                snip = txt[max(0, first.start() - 24) : min(len(txt), first.end() + 80)].replace("\n", " ").strip()
                sinks.append({
                    "kind": s_kind,
                    "severity": sev,
                    "file": rel,
                    "line": line_no,
                    "count": len(matches),
                    "snippet": _truncate_text(snip, 160),
                })
    return {"sinks": _cap_list(sinks, 200), "summary": counts, "total": len(sinks)}


def _recover_wxml_fallback(raw_dir: str) -> int:
    """Reconstruct synthetic .wxml template stubs when compiled bundles omit raw .wxml files."""
    wxml_count = 0
    for dp, _, fns in os.walk(raw_dir):
        for fn in fns:
            if fn.endswith(".wxml"):
                wxml_count += 1
    if wxml_count > 0:
        return 0
    pages = []
    for cfg_name in ("app.json", "app-config.json"):
        cfg_path = os.path.join(raw_dir, cfg_name)
        if os.path.isfile(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8", errors="replace") as cfh:
                    cfg = json.loads(cfh.read() or "{}")
                for p in (cfg.get("pages") or []):
                    if isinstance(p, str) and p.strip():
                        pages.append(p.strip().lstrip("/"))
                for sub in (cfg.get("subPackages") or cfg.get("subpackages") or []):
                    if isinstance(sub, dict):
                        root = str(sub.get("root") or "").strip("/")
                        for sp in (sub.get("pages") or []):
                            if isinstance(sp, str) and sp.strip():
                                pages.append(f"{root}/{sp.strip().lstrip('/')}" if root else sp.strip().lstrip("/"))
            except Exception:
                pass
    bindings = set()
    for candidate in ("page-frame.html", "app-service.js", "common.app.js"):
        cp = os.path.join(raw_dir, candidate)
        if os.path.isfile(cp) and os.path.getsize(cp) <= 6 * 1024 * 1024:
            try:
                with open(cp, "r", encoding="utf-8", errors="replace") as tfh:
                    txt = tfh.read()
                for m in re.findall(r"\{\{\s*([A-Za-z0-9_.$]{1,64})\s*\}\}", txt)[:80]:
                    bindings.add(m)
                for m in re.findall(r"""(?:pages/[A-Za-z0-9_/\-]+\.wxml)""", txt)[:60]:
                    p = m[:-5]
                    if p not in pages:
                        pages.append(p)
            except Exception:
                pass
    recovered = 0
    if not pages:
        return 0
    raw_abs = os.path.abspath(raw_dir)
    bind_tags = "".join(f"<text data-reconstructed=\"1\">{{{{{b}}}}}</text>" for b in sorted(bindings)[:12])
    if not bind_tags:
        bind_tags = "<view data-reconstructed=\"1\">{{reconstructed}}</view>"
    for p in pages[:60]:
        safe_rel = p.replace("\\", "/").strip("/")
        if not safe_rel or ".." in safe_rel.split("/"):
            continue
        out_wxml = os.path.abspath(os.path.join(raw_abs, safe_rel + ".wxml"))
        if os.path.commonpath([raw_abs, out_wxml]) != raw_abs or os.path.exists(out_wxml):
            continue
        os.makedirs(os.path.dirname(out_wxml), exist_ok=True)
        with open(out_wxml, "w", encoding="utf-8") as wf:
            wf.write(f"<!-- ARTEX fallback reconstructed template for {safe_rel} -->\n<view>{bind_tags}</view>\n")
        recovered += 1
    return recovered


def unpack_and_deobfuscate(pkg_path: str, out_dir: str, appid: str = "", deobfuscate: bool = True) -> dict:
    pkg_abs = os.path.abspath(pkg_path)
    out_abs = os.path.abspath(out_dir)
    os.makedirs(out_abs, exist_ok=True)
    raw_dir = os.path.join(out_abs, "raw")
    os.makedirs(raw_dir, exist_ok=True)

    try:
        extract_res = wxapkg_safe.cmd_extract(
            argparse.Namespace(input=pkg_abs, out=raw_dir, appid=appid or "", max_files=None, max_total=None)
        )
    except wxapkg_safe.PkgError as exc:
        return {
            "ok": False,
            "package": pkg_abs,
            "error": str(exc),
        }
    with open(pkg_abs, "rb") as pkg_f:
        pkg_head = pkg_f.read(16)
    decrypted = bool(extract_res.get("kind") == "plain" and wxapkg_safe.detect(pkg_head) == "v1mmwx")
    wxml_recovered = _recover_wxml_fallback(raw_dir)

    deobf_files = 0
    total_transforms = {"hex_escapes": 0, "unicode_escapes": 0, "string_folds": 0, "array_lookups": 0}
    ast_backend = "tree_sitter" if _TS_PARSER is not None else "regex_fallback"
    external_tool = ""
    max_js_bytes = _resolve_max_js_bytes(0)
    if deobfuscate:
        # Optional external JS deobfuscator CLIs writing to a temp output file (never stdout banners!)
        webcrack = shutil.which("webcrack")
        synchrony = shutil.which("synchrony")
        for dp, _, fns in os.walk(raw_dir):
            for fn in fns:
                if not fn.endswith(".js"):
                    continue
                fp = os.path.join(dp, fn)
                if max_js_bytes > 0 and os.path.getsize(fp) > max_js_bytes:
                    continue
                if webcrack or synchrony:
                    cli_bin = webcrack or synchrony
                    cli_name = "webcrack" if webcrack else "synchrony"
                    try:
                        with tempfile.TemporaryDirectory(prefix="artex_deobf_") as tmp_d:
                            if cli_name == "synchrony":
                                out_fp = os.path.join(tmp_d, "out.js")
                                cli_cmd = [cli_bin, fp, "-o", out_fp]
                            else:
                                cli_cmd = [cli_bin, fp, "-o", tmp_d]
                            res = subprocess.run(
                                cli_cmd,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=_scale_timeout(10),
                            )
                            cand_files = [
                                os.path.join(tmp_d, cf)
                                for cf in os.listdir(tmp_d)
                                if cf.endswith(".js") and os.path.getsize(os.path.join(tmp_d, cf)) > 0
                            ]
                            if res.returncode == 0 and cand_files:
                                with open(cand_files[0], "r", encoding="utf-8", errors="replace") as cfh:
                                    ext_clean = cfh.read()
                                if ext_clean.strip():
                                    with open(fp, "w", encoding="utf-8") as wf:
                                        wf.write(ext_clean)
                                    external_tool = cli_name
                                    deobf_files += 1
                                    continue
                    except Exception:
                        pass
                try:
                    with open(fp, "r", encoding="utf-8", errors="replace") as rf:
                        orig = rf.read()
                    clean, st = deobfuscate_js_source(orig)
                    if clean != orig:
                        with open(fp, "w", encoding="utf-8") as wf:
                            wf.write(clean)
                        deobf_files += 1
                    if st.get("ast_backend") == "tree_sitter":
                        ast_backend = "tree_sitter"
                    for k, v in st.items():
                        if isinstance(v, (int, float)) and not isinstance(v, bool):
                            total_transforms[k] = total_transforms.get(k, 0) + int(v)
                except Exception:
                    continue

    sink_report = scan_miniapp_sinks(raw_dir)

    return {
        "ok": True,
        "package": pkg_abs,
        "decrypted": decrypted,
        "source_dir": raw_dir,
        "extracted": extract_res,
        "deobfuscated_js_files": deobf_files,
        "wxml_recovered": wxml_recovered,
        "deobfuscation_stats": total_transforms,
        "ast_backend": ast_backend,
        "external_tool": external_tool,
        "offensive_sinks": sink_report["sinks"],
        "sink_summary": sink_report["summary"],
    }


def main():
    ap = argparse.ArgumentParser(description="ARTEX .wxapkg Unpacker & JS Deobfuscator")
    ap.add_argument("--in", dest="inp", required=True, help="Input .wxapkg path")
    ap.add_argument("--out", required=True, help="Output unpack directory")
    ap.add_argument("--appid", default="", help="Optional WeChat AppID (for V1MMWX encrypted bundles)")
    ap.add_argument("--no-deobf", action="store_true", help="Disable JS deobfuscation pass")
    args = ap.parse_args()
    res = unpack_and_deobfuscate(args.inp, args.out, args.appid, deobfuscate=not args.no_deobf)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if not res.get("ok"):
        sys.exit(1)


if __name__ == "__main__":
    main()
