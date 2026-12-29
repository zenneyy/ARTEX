#!/usr/bin/env python3
"""
skills/browser-extension-audit/scripts/ext_static_and_unpack.py
Universal browser extension acquirer (CRX2/CRX3, XPI, ZIP, unpacked dir, direct/store URLs)
and static Manifest V2/V3/WebExtension + Tree-Sitter JS cross-context taint & SBOM analyzer.
Zero hardcoded target payloads or static bypass catalogs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)

from artex_guard import (  # noqa: E402
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_url as _check_ssrf_url,
    enforce_program_profile as _enforce_program_profile,
    resolve_max_js_bytes as _resolve_max_js_bytes,
    safe_urlopen as _safe_urlopen,
    scale_timeout as _scale_timeout,
    truncate_text as _truncate_text,
)

try:
    import tree_sitter_javascript as _ts_js  # type: ignore
    from tree_sitter import Language as _TSLanguage, Parser as _TSParser  # type: ignore
    _TS_AVAILABLE = True
    _TS_LANG = _TSLanguage(_ts_js.language())
    _TS_PARSER = _TSParser(_TS_LANG)
except Exception:
    _ts_js = None
    _TSLanguage = None
    _TSParser = None
    _TS_AVAILABLE = False
    _TS_LANG = None
    _TS_PARSER = None


def _cap_list(items: list[Any], default_cap: int) -> list[Any]:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if raw:
        try:
            lim = max(0, int(raw))
            return items if lim == 0 else items[:lim]
        except Exception:
            pass
    return items if default_cap <= 0 else items[:default_cap]


MAX_ARCHIVE_BYTES = 120 * 1024 * 1024  # 120 MB safety bound
MAX_EXTRACTED_FILES = 4000
MAX_EXTRACTED_TOTAL_BYTES = 250 * 1024 * 1024

RE_CHROME_STORE_ID = re.compile(r"(?:chromewebstore\.google\.com|chrome\.google\.com/webstore)/.*?/([a-p]{32})(?:[/?#]|$)", re.I)
RE_EDGE_STORE_ID = re.compile(r"microsoftedge\.microsoft\.com/addons/detail/[^/]+/([a-p]{32})(?:[/?#]|$)", re.I)
RE_AMO_SLUG = re.compile(r"addons\.mozilla\.org/(?:[^/]+/)?firefox/addon/([^/?#]+)", re.I)
RE_URL_LITERAL = re.compile(r"""https?://[a-zA-Z0-9._\-:]+(?:/[^\s"'`<>()\\]{0,200})?""")
RE_SECRET_LITERAL = re.compile(
    r"""(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token|bearer|ghp_|AIza[0-9A-Za-z\-_]{35}|sk_live_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16})"""
)
RE_LIB_BANNER = re.compile(
    r"""(?i)\b(jquery|react|vue|angular|lodash|axios|dompurify|handlebars|mustache|marked|bootstrap|crypto-js|forge|tweetnacl|ethers|web3|protobufjs)\b[\s\-/v@:]{1,6}([0-9]+\.[0-9]+(?:\.[0-9A-Za-z\-]+)?)"""
)

DANGEROUS_PERMISSIONS = {
    "<all_urls>", "*://*/*", "http://*/*", "https://*/*",
    "cookies", "webRequest", "webRequestBlocking", "declarativeNetRequest",
    "declarativeNetRequestWithHostAccess", "debugger", "nativeMessaging",
    "scripting", "tabs", "activeTab", "history", "bookmarks", "downloads",
    "clipboardRead", "clipboardWrite", "management", "proxy", "privacy",
    "identity", "identity.email", "storage", "unlimitedStorage", "webNavigation",
    "userScripts", "offscreen", "sessions", "browsingData",
}

# Generic WebExtension JS source/sink specs (structural API categories, not exploit catalogs).
JS_SOURCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("window_postMessage", re.compile(r"""addEventListener\s*\(\s*['"]message['"]""")),
    ("runtime_onMessage", re.compile(r"""(?:chrome|browser)\.runtime\.onMessage\.addListener""")),
    ("runtime_onMessageExternal", re.compile(r"""(?:chrome|browser)\.runtime\.onMessageExternal\.addListener""")),
    ("runtime_onConnect", re.compile(r"""(?:chrome|browser)\.runtime\.onConnect(?:External)?\.addListener""")),
    ("url_location_input", re.compile(r"""(?:window\.)?location\.(?:search|hash|href)|URLSearchParams\s*\(""")),
    ("dom_custom_event", re.compile(r"""addEventListener\s*\(\s*['"][^'"]+['"]\s*,\s*(?:function|\([^)]*\)\s*=>)""")),
    ("storage_read", re.compile(r"""(?:chrome|browser)\.storage\.(?:local|sync|session|managed)\.get\s*\(""")),
]

JS_SINK_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("code_eval", "critical", re.compile(r"""\b(?:eval|Function)\s*\(|setTimeout\s*\(\s*[^,)]*['"`]|setInterval\s*\(\s*[^,)]*['"`]""")),
    ("script_injection_api", "critical", re.compile(r"""(?:chrome|browser)\.(?:tabs|scripting)\.executeScript\s*\(|(?:chrome|browser)\.userScripts\.register\s*\(""")),
    ("native_messaging_send", "critical", re.compile(r"""(?:chrome|browser)\.runtime\.(?:sendNativeMessage|connectNative)\s*\(""")),
    ("debugger_attach", "critical", re.compile(r"""(?:chrome|browser)\.debugger\.(?:attach|sendCommand)\s*\(""")),
    ("dom_html_sink", "high", re.compile(r"""\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|\bsrcdoc\s*="|Range\(\)\.createContextualFragment""")),
    ("navigation_redirect_sink", "high", re.compile(r"""(?:window\.)?location(?:\.href)?\s*=|location\.(?:assign|replace)\s*\(|(?:chrome|browser)\.tabs\.(?:create|update)\s*\(""")),
    ("cookie_access_api", "high", re.compile(r"""(?:chrome|browser)\.cookies\.(?:get|getAll|set)\s*\(""")),
    ("privileged_fetch_proxy", "high", re.compile(r"""\bfetch\s*\(|new\s+XMLHttpRequest\s*\(""")),
    ("dnr_rule_mutation", "high", re.compile(r"""(?:chrome|browser)\.declarativeNetRequest\.update(?:Dynamic|Session)Rules\s*\(""")),
    ("storage_write", "medium", re.compile(r"""(?:chrome|browser)\.storage\.(?:local|sync|session)\.set\s*\(|localStorage\.setItem\s*\(""")),
    ("runtime_sendMessage", "medium", re.compile(r"""(?:chrome|browser)\.runtime\.sendMessage\s*\(|postMessage\s*\(""")),
]

RE_WEAK_ORIGIN_CHECK = re.compile(
    r"""(?:event|e|msg|sender)\.(?:origin|url)\.(?:includes|indexOf|startsWith|endsWith)\s*\(|new\s+RegExp\([^)]*\)\.test\((?:event|e|sender)\.(?:origin|url)\)"""
)


def _load_custom_store_resolvers() -> dict[str, str]:
    raw = os.environ.get("ARTEX_EXT_STORE_RESOLVERS", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items() if k and v}
    except Exception:
        pass
    return {}


def resolve_store_download_url(source_url: str, allow_internal: bool = False) -> tuple[str, str, str]:
    """
    Resolve a browser store URL or direct archive URL into (download_url, format_hint, ext_id_or_slug).
    Works with any direct HTTPS .crx/.xpi/.zip URL as well as Chrome Web Store, Edge Add-ons,
    Firefox AMO, and optional ARTEX_EXT_STORE_RESOLVERS templates.
    """
    url = source_url.strip()
    custom = _load_custom_store_resolvers()
    for pat, tmpl in custom.items():
        m = re.search(pat, url)
        if m:
            groups = m.groups()
            token = groups[0] if groups else ""
            resolved = tmpl.replace("{id}", token).replace("{url}", urllib.parse.quote(url, safe=""))
            return resolved, "archive", token

    m_chrome = RE_CHROME_STORE_ID.search(url)
    if m_chrome:
        ext_id = m_chrome.group(1).lower()
        dl = (
            "https://clients2.google.com/service/update2/crx"
            f"?response=redirect&prodversion=131.0.0.0&acceptformat=crx2,crx3&x=id%3D{ext_id}%26uc"
        )
        return dl, "crx", ext_id

    m_edge = RE_EDGE_STORE_ID.search(url)
    if m_edge:
        ext_id = m_edge.group(1).lower()
        dl = (
            "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
            f"?response=redirect&prod=chromiumcrx&prodchannel=&x=id%3D{ext_id}%26installsource%3Dondemand%26uc"
        )
        return dl, "crx", ext_id

    m_amo = RE_AMO_SLUG.search(url)
    if m_amo:
        slug = m_amo.group(1)
        api_url = f"https://addons.mozilla.org/api/v5/addons/addon/{urllib.parse.quote(slug)}/"
        _check_ssrf_url(api_url, allow_internal=allow_internal)
        req = urllib.request.Request(api_url, headers={"User-Agent": os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"})
        with _safe_urlopen(req, timeout=_scale_timeout(25), allow_internal=allow_internal) as resp:
            meta = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace"))
        cur = meta.get("current_version") or {}
        file_obj = cur.get("file") or {}
        dl_url = str(file_obj.get("url") or "").strip()
        if not dl_url:
            raise ValueError(f"AMO API did not return a downloadable .xpi file URL for slug {slug!r}")
        return dl_url, "xpi", slug

    low_path = urllib.parse.urlparse(url).path.lower()
    fmt = "zip"
    if low_path.endswith(".crx"):
        fmt = "crx"
    elif low_path.endswith(".xpi"):
        fmt = "xpi"
    slug = Path(urllib.parse.urlparse(url).path).stem or hashlib.sha256(url.encode()).hexdigest()[:12]
    return url, fmt, slug


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            break
    raise ValueError("Invalid protobuf varint")


def _iter_proto_fields(buf: bytes):
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 0x7
        if wt == 0:
            v, pos = _read_varint(buf, pos)
            yield fn, wt, v
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            if pos + ln > n:
                break
            yield fn, wt, buf[pos : pos + ln]
            pos += ln
        elif wt == 1:
            pos += 8
        elif wt == 5:
            pos += 4
        else:
            break


def _extract_crx3_id(hdr_bytes: bytes) -> str:
    """Extract 32-char Chromium extension ID from CRX3 CrxFileHeader protobuf."""
    try:
        pubkey_der = b""
        for fn, wt, val in _iter_proto_fields(hdr_bytes):
            if wt != 2:
                continue
            if fn == 10000:
                for sfn, swt, sval in _iter_proto_fields(val):
                    if sfn == 1 and swt == 2 and len(sval) == 16:
                        return "".join(chr(ord("a") + (b >> 4)) + chr(ord("a") + (b & 0xF)) for b in sval)
            elif fn in (2, 3) and not pubkey_der:
                for pfn, pwt, pval in _iter_proto_fields(val):
                    if pfn == 1 and pwt == 2 and pval:
                        pubkey_der = pval
                        break
        if pubkey_der:
            return _chromium_id_from_pubkey(pubkey_der)
    except Exception:
        pass
    return ""


def extract_zip_offset_from_crx(raw: bytes) -> tuple[int, str, str]:
    """
    Parse CRX2 or CRX3 header to find exact ZIP payload offset and derive deterministic
    Chromium extension ID when public key / signed crx_id bytes are present in CRX2/CRX3.
    Returns (zip_offset, crx_format, derived_ext_id).
    """
    if len(raw) >= 4 and raw[:4] == b"PK\x03\x04":
        return 0, "zip_or_xpi", ""
    if len(raw) >= 12 and raw[:4] == b"Cr24":
        version = struct.unpack("<I", raw[4:8])[0]
        if version == 2 and len(raw) >= 16:
            pub_len, sig_len = struct.unpack("<II", raw[8:16])
            offset = 16 + pub_len + sig_len
            ext_id = _chromium_id_from_pubkey(raw[16 : 16 + pub_len]) if pub_len > 0 else ""
            if offset < len(raw) and raw[offset : offset + 4] == b"PK\x03\x04":
                return offset, "crx2", ext_id
            raise ValueError("Invalid CRX2 header: ZIP payload marker missing at declared offset")
        if version == 3:
            hdr_len = struct.unpack("<I", raw[8:12])[0]
            offset = 12 + hdr_len
            ext_id = _extract_crx3_id(raw[12 : min(len(raw), offset)])
            if offset < len(raw) and raw[offset : offset + 4] == b"PK\x03\x04":
                return offset, "crx3", ext_id
            raise ValueError("Invalid CRX3 header: ZIP payload marker missing at declared offset")
        raise ValueError(f"Unsupported CRX version: {version}")
    # Fallback only for non-Cr24 wrappers: locate first PK\x03\x04 marker within the first 256 KB
    idx = raw.find(b"PK\x03\x04", 0, min(len(raw), 256 * 1024))
    if idx >= 0:
        return idx, "crx_fallback", ""
    raise ValueError("Input archive is not a valid CRX2/CRX3/XPI/ZIP package (missing PKZIP header)")


def _chromium_id_from_pubkey(pubkey_der: bytes) -> str:
    if not pubkey_der:
        return ""
    digest = hashlib.sha256(pubkey_der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(ch, 16)) for ch in digest)


def safe_extract_archive(archive_path: Path, out_dir: Path) -> dict[str, Any]:
    st_size = archive_path.stat().st_size
    if st_size > MAX_ARCHIVE_BYTES:
        raise ValueError(f"Extension archive exceeds {MAX_ARCHIVE_BYTES} bytes limit")
    with open(archive_path, "rb") as afh:
        head = afh.read(min(st_size, 256 * 1024))
    zip_off, pkg_fmt, derived_id = extract_zip_offset_from_crx(head)
    out_dir.mkdir(parents=True, exist_ok=True)
    resolved_out = out_dir.resolve()

    tmp_zip: Path | None = None
    zip_target = archive_path
    if zip_off > 0:
        tmp_zip = out_dir / ".artex_payload.zip"
        with open(archive_path, "rb") as src_af, open(tmp_zip, "wb") as dst_zf:
            src_af.seek(zip_off)
            shutil.copyfileobj(src_af, dst_zf, length=65536)
        zip_target = tmp_zip

    files_extracted = 0
    total_bytes = 0
    try:
        with zipfile.ZipFile(zip_target, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ValueError(f"Symlink ZIP entry rejected: {info.filename}")
                files_extracted += 1
                if files_extracted > MAX_EXTRACTED_FILES:
                    raise ValueError(f"Archive exceeds {MAX_EXTRACTED_FILES} files limit")
                norm_name = info.filename.replace("\\", "/").lstrip("/")
                dest = (resolved_out / norm_name).resolve()
                if os.path.commonpath([str(resolved_out), str(dest)]) != str(resolved_out):
                    raise ValueError(f"ZIP-slip path traversal rejected: {info.filename}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with zf.open(info, "r") as src_f, open(dest, "wb") as dst_f:
                        while True:
                            chunk = src_f.read(65536)
                            if not chunk:
                                break
                            total_bytes += len(chunk)
                            if total_bytes > MAX_EXTRACTED_TOTAL_BYTES:
                                raise ValueError(f"Extracted size exceeds {MAX_EXTRACTED_TOTAL_BYTES} bytes limit")
                            dst_f.write(chunk)
                except Exception:
                    dest.unlink(missing_ok=True)
                    raise
    finally:
        if tmp_zip is not None:
            tmp_zip.unlink(missing_ok=True)

    return {
        "package_format": pkg_fmt,
        "derived_extension_id": derived_id,
        "files_extracted": files_extracted,
        "extracted_bytes": total_bytes,
        "unpacked_dir": str(resolved_out),
    }


def download_extension_archive(url: str, dest_dir: Path, allow_internal: bool = False) -> tuple[Path, dict[str, Any]]:
    dl_url, fmt_hint, slug = resolve_store_download_url(url, allow_internal=allow_internal)
    _check_ssrf_url(dl_url, allow_internal=allow_internal)
    _enforce_program_profile(dl_url, allow_internal=allow_internal)
    req = urllib.request.Request(
        dl_url,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept": "*/*",
        },
    )
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", slug).strip("._") or "extension"
    archive_path = dest_dir / f"{safe_slug}.{fmt_hint}"
    total = 0
    with _safe_urlopen(req, timeout=_scale_timeout(45), allow_internal=allow_internal) as resp, open(archive_path, "wb") as out_f:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ARCHIVE_BYTES:
                raise ValueError(f"Downloaded extension archive exceeds {MAX_ARCHIVE_BYTES} bytes")
            out_f.write(chunk)
    return archive_path, {
        "source_url": url,
        "resolved_download_url": dl_url,
        "format_hint": fmt_hint,
        "slug": safe_slug,
        "downloaded_bytes": total,
        "archive_path": str(archive_path.resolve()),
    }


def parse_manifest(unpacked_dir: Path) -> dict[str, Any]:
    manifest_path = unpacked_dir / "manifest.json"
    if not manifest_path.is_file():
        # Handle single nested top-level folder inside ZIP
        sub_manifests = list(unpacked_dir.glob("*/manifest.json"))
        if len(sub_manifests) == 1:
            manifest_path = sub_manifests[0]
            unpacked_dir = manifest_path.parent
        else:
            raise FileNotFoundError(f"manifest.json not found in {unpacked_dir}")

    raw_text = manifest_path.read_text(encoding="utf-8-sig", errors="replace")
    manifest = json.loads(raw_text)
    mv = int(manifest.get("manifest_version") or 2)

    perms = [str(p) for p in (manifest.get("permissions") or []) if isinstance(p, str)]
    host_perms = [str(p) for p in (manifest.get("host_permissions") or []) if isinstance(p, str)]
    opt_perms = [str(p) for p in (manifest.get("optional_permissions") or []) if isinstance(p, str)]
    opt_host_perms = [str(p) for p in (manifest.get("optional_host_permissions") or []) if isinstance(p, str)]

    all_perms = perms + host_perms
    dangerous = sorted({p for p in all_perms if p in DANGEROUS_PERMISSIONS or "://*/*" in p or p == "<all_urls>"})

    # Normalize entry surfaces dynamically from manifest.json
    entry_surfaces: dict[str, Any] = {
        "popup": [],
        "options": [],
        "side_panel": [],
        "devtools": [],
        "background": [],
        "content_scripts": [],
        "web_accessible_resources": [],
        "sandbox_pages": [],
        "externally_connectable": manifest.get("externally_connectable") or {},
    }

    for act_key in ("action", "browser_action", "page_action"):
        act = manifest.get(act_key)
        if isinstance(act, dict) and act.get("default_popup"):
            entry_surfaces["popup"].append(str(act["default_popup"]))
    if manifest.get("options_page"):
        entry_surfaces["options"].append(str(manifest["options_page"]))
    if isinstance(manifest.get("options_ui"), dict) and manifest["options_ui"].get("page"):
        entry_surfaces["options"].append(str(manifest["options_ui"]["page"]))
    if isinstance(manifest.get("side_panel"), dict) and manifest["side_panel"].get("default_path"):
        entry_surfaces["side_panel"].append(str(manifest["side_panel"]["default_path"]))
    if isinstance(manifest.get("sidebar_action"), dict) and manifest["sidebar_action"].get("default_panel"):
        entry_surfaces["side_panel"].append(str(manifest["sidebar_action"]["default_panel"]))
    if manifest.get("devtools_page"):
        entry_surfaces["devtools"].append(str(manifest["devtools_page"]))

    bg = manifest.get("background")
    if isinstance(bg, dict):
        if bg.get("service_worker"):
            entry_surfaces["background"].append({"kind": "service_worker", "path": str(bg["service_worker"]), "type": str(bg.get("type") or "classic")})
        for sc in bg.get("scripts") or []:
            entry_surfaces["background"].append({"kind": "script", "path": str(sc)})
        if bg.get("page"):
            entry_surfaces["background"].append({"kind": "page", "path": str(bg["page"])})

    for cs in manifest.get("content_scripts") or []:
        if not isinstance(cs, dict):
            continue
        entry_surfaces["content_scripts"].append({
            "matches": list(cs.get("matches") or []),
            "js": list(cs.get("js") or []),
            "css": list(cs.get("css") or []),
            "world": str(cs.get("world") or "ISOLATED"),
            "all_frames": bool(cs.get("all_frames", False)),
            "run_at": str(cs.get("run_at") or "document_idle"),
        })

    for war in manifest.get("web_accessible_resources") or []:
        if isinstance(war, str):
            entry_surfaces["web_accessible_resources"].append({"resources": [war], "matches": ["<all_urls>"], "use_dynamic_url": False})
        elif isinstance(war, dict):
            entry_surfaces["web_accessible_resources"].append({
                "resources": list(war.get("resources") or []),
                "matches": list(war.get("matches") or []),
                "extension_ids": list(war.get("extension_ids") or []),
                "use_dynamic_url": bool(war.get("use_dynamic_url", False)),
            })

    if isinstance(manifest.get("sandbox"), dict):
        entry_surfaces["sandbox_pages"] = list(manifest["sandbox"].get("pages") or [])

    csp_raw = manifest.get("content_security_policy")
    csp_issues: list[str] = []
    csp_strings: list[str] = []
    if isinstance(csp_raw, str):
        csp_strings.append(csp_raw)
    elif isinstance(csp_raw, dict):
        for k, v in csp_raw.items():
            if isinstance(v, str):
                csp_strings.append(f"{k}: {v}")
    for cs in csp_strings:
        low = cs.lower()
        if "unsafe-eval" in low:
            csp_issues.append("CSP allows unsafe-eval")
        if "unsafe-inline" in low:
            csp_issues.append("CSP allows unsafe-inline")
        if "http://" in low or "https://*" in low or " * " in low:
            csp_issues.append("CSP whitelists broad or plaintext remote script origins")

    ext_id_hint = ""
    bsg = manifest.get("browser_specific_settings") or manifest.get("applications") or {}
    if isinstance(bsg, dict) and isinstance(bsg.get("gecko"), dict):
        ext_id_hint = str(bsg["gecko"].get("id") or "")

    return {
        "extension_root": str(unpacked_dir.resolve()),
        "manifest_path": str(manifest_path.resolve()),
        "manifest_version": mv,
        "name": str(manifest.get("name") or unpacked_dir.name),
        "version": str(manifest.get("version") or ""),
        "description": str(manifest.get("description") or ""),
        "extension_id_hint": ext_id_hint,
        "permissions": perms,
        "host_permissions": host_perms,
        "optional_permissions": opt_perms + opt_host_perms,
        "dangerous_permissions": dangerous,
        "has_native_messaging": "nativeMessaging" in perms or "nativeMessaging" in opt_perms,
        "entry_surfaces": entry_surfaces,
        "csp_raw": csp_raw,
        "csp_issues": csp_issues,
        "manifest_digest": hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()[:16],
    }


def _surface_role_for_file(rel_posix: str, manifest_info: dict[str, Any]) -> str:
    es = manifest_info.get("entry_surfaces") or {}
    for bg in es.get("background") or []:
        if rel_posix == str(bg.get("path") or "").lstrip("./"):
            return "background_" + str(bg.get("kind") or "script")
    for cs in es.get("content_scripts") or []:
        for p in cs.get("js") or []:
            if rel_posix == str(p).lstrip("./"):
                world = str(cs.get("world") or "ISOLATED").lower()
                return f"content_script_{world}"
    for key in ("popup", "options", "side_panel", "devtools", "sandbox_pages"):
        for p in es.get(key) or []:
            if rel_posix == str(p).lstrip("./"):
                return key
    for war in es.get("web_accessible_resources") or []:
        for pat in war.get("resources") or []:
            if pat == rel_posix or (pat.endswith("*") and rel_posix.startswith(pat[:-1])):
                return "web_accessible_resource"
    return "bundle_or_asset"


def _ts_extract_call_metrics(src_bytes: bytes) -> dict[str, Any]:
    """Use cached module-level Tree-Sitter JS parser when available to extract call metrics."""
    if not _TS_AVAILABLE or _TS_PARSER is None:
        return {"ast_engine": "regex_fallback"}
    try:
        tree = _TS_PARSER.parse(src_bytes)
        call_count = 0
        listener_nodes = 0
        eval_calls = 0
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type == "call_expression":
                call_count += 1
                fn_node = node.child_by_field_name("function")
                if fn_node is not None:
                    fn_txt = src_bytes[fn_node.start_byte : fn_node.end_byte].decode("utf-8", errors="ignore")
                    if fn_txt in ("eval", "Function") or fn_txt.endswith(".executeScript"):
                        eval_calls += 1
                    if fn_txt.endswith("addEventListener") or fn_txt.endswith("addListener"):
                        listener_nodes += 1
            for ch in node.children:
                stack.append(ch)
        return {
            "ast_engine": "tree_sitter_javascript",
            "call_expressions": call_count,
            "listener_registrations": listener_nodes,
            "dynamic_exec_calls": eval_calls,
        }
    except Exception:
        return {"ast_engine": "regex_fallback"}


_MSG_LISTENER_RE = re.compile(
    r"""addEventListener\s*\(\s*['"]message['"]|(?:chrome|browser)\.runtime\.onMessage(?:External)?\.addListener|(?:chrome|browser)\.runtime\.onConnect(?:External)?\.addListener"""
)
_ORIGIN_CHECK_RE = re.compile(
    r"""\b(?:ev|event|e|msg|message)\.origin\b|\bsender\.(?:id|url|origin|tab)\b"""
)


def audit_unpacked_extension(manifest_info: dict[str, Any]) -> dict[str, Any]:
    root = Path(manifest_info["extension_root"])
    ast_findings: list[dict[str, Any]] = []
    cross_context_chains: list[dict[str, Any]] = []
    backend_endpoints: set[str] = set()
    secret_hits: list[dict[str, Any]] = []
    bundled_libraries: dict[str, dict[str, str]] = {}
    native_host_names: set[str] = set()
    ast_engine_used = "regex_fallback"
    max_js_bytes = _resolve_max_js_bytes(0)

    re_native_host = re.compile(r"""(?:sendNativeMessage|connectNative)\s*\(\s*['"]([a-zA-Z0-9._-]+)['"]""")

    scanned_files = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()

        if path.name == "package.json":
            try:
                pj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                for sec in ("dependencies", "devDependencies"):
                    deps = pj.get(sec)
                    if isinstance(deps, dict):
                        for prod, ver in deps.items():
                            clean_v = str(ver).lstrip("^~>=< ")
                            bundled_libraries[f"npm:{prod}"] = {"ecosystem": "npm", "product": str(prod), "version": clean_v, "source": rel}
            except Exception:
                pass

        if suffix not in (".js", ".mjs", ".cjs", ".ts", ".html", ".htm", ".json"):
            continue
        if max_js_bytes > 0 and path.stat().st_size > max_js_bytes:
            continue

        scanned_files += 1
        raw_bytes = path.read_bytes()
        text = raw_bytes.decode("utf-8", errors="replace")
        role = _surface_role_for_file(rel, manifest_info)

        for m in RE_URL_LITERAL.finditer(text):
            u = m.group(0).rstrip(".,;:\"'`)")
            host = (urllib.parse.urlparse(u).hostname or "").lower()
            if host and not host.endswith(("w3.org", "mozilla.org", "schemas.openxmlformats.org", "json-schema.org", "example.com")):
                backend_endpoints.add(u)

        for m in RE_LIB_BANNER.finditer(text):
            prod = m.group(1).lower()
            ver = m.group(2)
            bundled_libraries[f"npm:{prod}"] = {"ecosystem": "npm", "product": prod, "version": ver, "source": rel}

        for m in re_native_host.finditer(text):
            native_host_names.add(m.group(1))

        for m in RE_SECRET_LITERAL.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            snippet = text[max(0, m.start() - 16) : min(len(text), m.end() + 24)].replace("\n", " ").strip()
            secret_hits.append({"file": rel, "line": line_no, "match_preview": _truncate_text(snippet, 80)})

        if suffix == ".json":
            continue

        ts_meta = _ts_extract_call_metrics(raw_bytes) if suffix in (".js", ".mjs", ".cjs") else {"ast_engine": "html_scan"}
        if ts_meta.get("ast_engine") == "tree_sitter_javascript":
            ast_engine_used = "tree_sitter_javascript"

        sources_hit: list[str] = []
        for s_name, s_pat in JS_SOURCE_PATTERNS:
            if s_pat.search(text):
                sources_hit.append(s_name)

        sinks_hit: list[dict[str, Any]] = []
        for sink_name, sev, sink_pat in JS_SINK_PATTERNS:
            matches = list(sink_pat.finditer(text))
            if matches:
                first = matches[0]
                line_no = text.count("\n", 0, first.start()) + 1
                snippet = text[max(0, first.start() - 40) : min(len(text), first.end() + 80)].replace("\n", " ").strip()
                sinks_hit.append({
                    "sink": sink_name,
                    "severity": sev,
                    "count": len(matches),
                    "line": line_no,
                    "snippet": _truncate_text(snippet, 180),
                })

        weak_origin = bool(RE_WEAK_ORIGIN_CHECK.search(text))
        listener_matches = list(_MSG_LISTENER_RE.finditer(text))
        missing_origin_check = False
        if listener_matches:
            for lm in listener_matches:
                window = text[lm.start() : min(len(text), lm.end() + 600)]
                if not _ORIGIN_CHECK_RE.search(window):
                    missing_origin_check = True
                    break

        if sinks_hit or weak_origin or missing_origin_check:
            ast_findings.append({
                "file": rel,
                "surface_role": role,
                "sources": sources_hit,
                "sinks": sinks_hit,
                "weak_origin_check": weak_origin,
                "missing_origin_check": missing_origin_check,
                "ast_metrics": ts_meta,
            })

        if sources_hit and sinks_hit:
            for sk in sinks_hit:
                if sk["severity"] in ("critical", "high"):
                    cross_context_chains.append({
                        "file": rel,
                        "surface_role": role,
                        "sources": sources_hit,
                        "sink": sk["sink"],
                        "severity": sk["severity"],
                        "line": sk["line"],
                        "weak_or_missing_origin_guard": weak_origin or missing_origin_check,
                        "snippet": sk["snippet"],
                    })

    # Highlight cross-world / main-world content scripts and wildcard WAR surfaces
    surface_risks: list[dict[str, Any]] = []
    es = manifest_info.get("entry_surfaces") or {}
    for cs in es.get("content_scripts") or []:
        if str(cs.get("world") or "ISOLATED").upper() == "MAIN":
            surface_risks.append({
                "kind": "content_script_main_world",
                "severity": "medium",
                "detail": f"Content script executes in page MAIN world on {cs.get('matches')}: {cs.get('js')}",
            })
    for war in es.get("web_accessible_resources") or []:
        html_wars = [r for r in (war.get("resources") or []) if str(r).lower().endswith((".html", ".htm", "*"))]
        if html_wars and not war.get("use_dynamic_url"):
            surface_risks.append({
                "kind": "exposed_war_html",
                "severity": "medium",
                "detail": f"web_accessible_resources exposes {html_wars} to {war.get('matches')} without use_dynamic_url",
            })
    ext_conn = es.get("externally_connectable") or {}
    if isinstance(ext_conn, dict) and ext_conn.get("matches"):
        surface_risks.append({
            "kind": "externally_connectable_origins",
            "severity": "medium",
            "detail": f"externally_connectable accepts direct runtime messages from {ext_conn.get('matches')}",
        })

    return {
        "status": "ok",
        "ast_engine": ast_engine_used,
        "files_scanned": scanned_files,
        "manifest": manifest_info,
        "surface_risks": surface_risks,
        "ast_findings": _cap_list(ast_findings, 120),
        "cross_context_chains": _cap_list(cross_context_chains, 80),
        "backend_endpoints": _cap_list(sorted(backend_endpoints), 200),
        "native_messaging_hosts": sorted(native_host_names),
        "secrets": _cap_list(secret_hits, 30),
        "bundled_libraries": _cap_list(list(bundled_libraries.values()), 100),
    }


def acquire_and_audit(source: str, source_url: str, out_dir: str, allow_internal: bool = False) -> dict[str, Any]:
    out_root = Path(out_dir).resolve() if out_dir else Path(tempfile.mkdtemp(prefix="artex_ext_"))
    out_root.mkdir(parents=True, exist_ok=True)
    acquire_meta: dict[str, Any] = {}

    if source_url.strip():
        dl_path, dl_meta = download_extension_archive(source_url.strip(), out_root / "_archives", allow_internal=allow_internal)
        acquire_meta.update(dl_meta)
        unpack_meta = safe_extract_archive(dl_path, out_root / dl_meta["slug"])
        acquire_meta.update(unpack_meta)
        unpacked_path = Path(unpack_meta["unpacked_dir"])
    elif source.strip():
        src_p = Path(source.strip()).resolve()
        if not src_p.exists():
            raise FileNotFoundError(f"Extension source not found: {src_p}")
        if src_p.is_dir():
            unpacked_path = src_p
            acquire_meta["package_format"] = "unpacked_dir"
            acquire_meta["unpacked_dir"] = str(src_p)
        else:
            slug = re.sub(r"[^A-Za-z0-9._-]+", "_", src_p.stem).strip("._") or "extension"
            unpack_meta = safe_extract_archive(src_p, out_root / slug)
            acquire_meta.update(unpack_meta)
            unpacked_path = Path(unpack_meta["unpacked_dir"])
    else:
        raise ValueError("Either --source (local path) or --source-url (store/archive URL) is required")

    manifest_info = parse_manifest(unpacked_path)
    if not manifest_info.get("extension_id_hint") and acquire_meta.get("derived_extension_id"):
        manifest_info["extension_id_hint"] = acquire_meta["derived_extension_id"]
    report = audit_unpacked_extension(manifest_info)
    report["acquisition"] = acquire_meta
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description="ARTEX Browser Extension Unpacker & Static AST/SBOM Auditor")
    ap.add_argument("--source", default="", help="Local .crx / .xpi / .zip / unpacked directory")
    ap.add_argument("--source-url", default="", help="Chrome Web Store, Edge Add-ons, Firefox AMO, or direct .crx/.xpi/.zip URL")
    ap.add_argument("--out-dir", default="", help="Output directory for unpacked extension")
    ap.add_argument("--allow-internal-targets", action="store_true", help="Allow loopback/private lab download URLs")
    args = ap.parse_args()

    allow_internal = bool(args.allow_internal_targets or _guard_allow_internal())
    try:
        res = acquire_and_audit(args.source, args.source_url, args.out_dir, allow_internal=allow_internal)
    except Exception as exc:
        res = {"status": "error", "error": str(exc)}
        print(json.dumps(res, indent=2, ensure_ascii=False))
        sys.exit(1)

    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
