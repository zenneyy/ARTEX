#!/usr/bin/env python3
"""
android_dynamic_engine.py - ARTEX Authorized Android AVD Security Assessment Engine
===================================================================================
Supports Google AOSP x86_64 AVD (google_apis_playstore + rootAVD/Magisk + libndk_translation)
bridged over ADB_SERVER_SOCKET / ANDROID_SERIAL for authorized OWASP MASVS security testing:
  - Framework & protection fingerprinting (Java/Kotlin, Flutter, React Native, Xamarin, Unity IL2CPP)
  - 3-way APK acquisition (Play Store open & split-APK pull, local APK/split install, storage audit)
  - Exported component & Deep Link access-control auditing (Activities, Providers, Services, Receivers)
  - UIAutomator screen exploration + screenshot capture under ARTEX/Burp MITM proxy
  - Private storage hygiene, logcat secret/exception diagnostics, and tombstone native crash parsing
  - Structured step-by-step learning timeline events (phase, what, why_learn_note, cwe, command)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (  # noqa: E402
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_url as _check_ssrf_url,
    safe_urlopen as _safe_urlopen,
    scale_timeout as _scale_timeout,
    truncate_text as _truncate_text,
)


def _cap_list(items: list[Any], default_cap: int) -> list[Any]:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if raw:
        try:
            lim = max(0, int(raw))
            return items if lim == 0 else items[:lim]
        except Exception:
            pass
    return items if default_cap <= 0 else items[:default_cap]


MAX_APK_DOWNLOAD_BYTES = 512 * 1024 * 1024


PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
SNAP_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/@?=&%+-]{1,256}$")
SECRET_LINE_RE = re.compile(
    r"(?i)(authorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{12,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}|"
    r"AIza[0-9A-Za-z\-_]{35}|A(?:KI|SI)A[0-9A-Z]{16}|(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{10,})"
)
CRASH_LIB_RE = re.compile(r"(lib[A-Za-z0-9_.\-]+\.so)")


def _mask_secret_line(line: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        val = m.group(0)
        if len(val) <= 12:
            return "***"
        return val[:8] + "***(" + str(len(val)) + ")"

    return SECRET_LINE_RE.sub(_repl, line)[:240]


def _adb_base() -> list[str]:
    adb = shutil.which("adb") or "adb"
    serial = os.environ.get("ANDROID_SERIAL", "").strip()
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    return cmd


def _run_adb(args: list[str], timeout: int = 15) -> tuple[int, str]:
    cmd = _adb_base() + args
    eff_timeout = _scale_timeout(timeout)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=eff_timeout)
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return proc.returncode, out
    except subprocess.TimeoutExpired:
        return 124, "adb command timed out"
    except FileNotFoundError:
        return 127, "adb binary not found in PATH"
    except Exception as exc:
        return 1, str(exc)


def parse_snapshot_list(raw: str) -> list[str]:
    snaps: list[str] = []
    seen: set[str] = set()
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line or line.startswith(("List of", "ID", "OK")):
            continue
        parts = line.split()
        if len(parts) >= 2 and SNAP_RE.match(parts[1]) and parts[1] not in seen:
            seen.add(parts[1])
            snaps.append(parts[1])
    return snaps


def fingerprint_apk_artifact(apk_path: str) -> dict[str, Any]:
    """Static architecture, framework, ABI, and security-surface fingerprinting for APK/XAPK/AAB."""
    p = Path(apk_path)
    if not p.exists():
        return {"error": f"APK path not found: {apk_path}"}

    info: dict[str, Any] = {
        "apk_path": str(p),
        "size_bytes": p.stat().st_size,
        "framework": "standard_android",
        "frameworks_detected": [],
        "dex_count": 0,
        "abis": [],
        "native_libs": [],
        "has_network_security_config": False,
        "flutter_lib": "",
        "react_native_bundle": "",
        "xamarin_assemblies": 0,
        "unity_il2cpp": False,
    }
    abis: set[str] = set()
    native_libs: list[str] = []
    frameworks: list[str] = []

    try:
        with zipfile.ZipFile(p, "r") as zf:
            names = zf.namelist()
            for n in names:
                nl = n.lower()
                if nl.endswith(".dex") and "/" not in nl:
                    info["dex_count"] += 1
                elif nl.startswith("lib/") and nl.endswith(".so"):
                    parts = n.split("/")
                    if len(parts) >= 3:
                        abis.add(parts[1])
                        native_libs.append(n)
                    if parts[-1] == "libflutter.so":
                        info["flutter_lib"] = n
                        if "flutter" not in frameworks:
                            frameworks.append("flutter")
                    elif parts[-1] == "libil2cpp.so":
                        info["unity_il2cpp"] = True
                        if "unity_il2cpp" not in frameworks:
                            frameworks.append("unity_il2cpp")
                elif nl.endswith("index.android.bundle"):
                    info["react_native_bundle"] = n
                    if "react_native" not in frameworks:
                        frameworks.append("react_native")
                elif nl.startswith("assemblies/") and nl.endswith(".dll"):
                    info["xamarin_assemblies"] += 1
                    if "xamarin" not in frameworks:
                        frameworks.append("xamarin")
                elif "network_security_config" in nl and nl.endswith(".xml"):
                    info["has_network_security_config"] = True
    except zipfile.BadZipFile:
        return {"error": f"invalid zip/APK archive: {apk_path}"}

    info["abis"] = sorted(abis)
    info["native_libs"] = _cap_list(sorted(native_libs), 60)
    info["frameworks_detected"] = frameworks
    if frameworks:
        info["framework"] = frameworks[0]
    elif native_libs:
        info["framework"] = "android_native_jni"
    return info


def parse_logcat_diagnostics(raw_logcat: str) -> dict[str, Any]:
    """Parses logcat output for credential/token leak indicators and native/Java crash frames."""
    secret_hits: list[str] = []
    crash_lines: list[str] = []
    crash_libs: set[str] = set()
    for line in (raw_logcat or "").splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if SECRET_LINE_RE.search(s):
            secret_hits.append(_mask_secret_line(s))
        if any(k in low for k in ("fatal signal", "sigsegv", "sigabrt", "fortify", "fatal exception", "backtrace:")):
            crash_lines.append(_truncate_text(s, 240))
            for m in CRASH_LIB_RE.findall(s):
                crash_libs.add(m)
    return {
        "secret_leak_indicators": _cap_list(secret_hits, 20),
        "crash_lines": _cap_list(crash_lines, 40),
        "crash_native_libs": sorted(crash_libs),
    }


def parse_uiautomator_nodes(xml_text: str) -> list[dict[str, Any]]:
    """Extracts clickable/editable UI nodes with center coordinates from uiautomator XML dump."""
    nodes: list[dict[str, Any]] = []
    if not xml_text or "<hierarchy" not in xml_text:
        return nodes
    bounds_re = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return nodes
    for elem in root.iter("node"):
        clickable = elem.attrib.get("clickable") == "true"
        cls = elem.attrib.get("class", "")
        text = (elem.attrib.get("text") or "").strip()
        desc = (elem.attrib.get("content-desc") or "").strip()
        res_id = (elem.attrib.get("resource-id") or "").strip()
        bounds = elem.attrib.get("bounds", "")
        bm = bounds_re.match(bounds)
        if not bm:
            continue
        x1, y1, x2, y2 = map(int, bm.groups())
        if x2 <= x1 or y2 <= y1:
            continue
        cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
        if clickable or "EditText" in cls:
            nodes.append({
                "class": cls.rsplit(".", 1)[-1],
                "text": text[:80],
                "desc": desc[:80],
                "resource_id": res_id[:120],
                "clickable": clickable,
                "editable": "EditText" in cls,
                "cx": cx,
                "cy": cy,
            })
        if len(nodes) >= 40:
            break
    return nodes


def synthesize_component_audit_plan(
    package_name: str,
    exported_components: list[dict[str, Any]],
    deep_links: list[str],
    mode: str = "non_destructive",
) -> list[dict[str, Any]]:
    """Builds a deterministic, OWASP MASVS component & deep-link verification plan."""
    plan: list[dict[str, Any]] = []
    if not package_name or not PKG_RE.match(package_name):
        return plan

    comp_limit = 45 if mode == "maximum_destructive" else 25
    for comp in (exported_components or [])[:comp_limit]:
        kind = str(comp.get("kind") or "").lower()
        name = str(comp.get("name") or "").strip()
        auth = str(comp.get("authorities") or "").strip()
        if kind == "activity" and name and SAFE_TOKEN_RE.match(name):
            plan.append({
                "kind": "activity",
                "target": f"{package_name}/{name}",
                "adb_args": ["shell", "am", "start", "-W", "-n", f"{package_name}/{name}"],
                "cwe": "CWE-926",
                "why": "Exported Activity without signature permission can be started by any local app, potentially bypassing authentication screens or exposing internal WebViews.",
            })
        elif kind == "provider" and auth and SAFE_TOKEN_RE.match(auth):
            plan.append({
                "kind": "provider",
                "target": f"content://{auth}/",
                "adb_args": ["shell", "content", "query", "--uri", f"content://{auth}/"],
                "cwe": "CWE-926",
                "why": "Exported ContentProvider without readPermission restrictions can leak app database rows or file descriptors to untrusted apps.",
            })
            if mode == "maximum_destructive":
                plan.append({
                    "kind": "provider_sqli",
                    "target": f"content://{auth}/ (projection)",
                    "adb_args": ["shell", "content", "query", "--uri", f"content://{auth}/", "--projection", "* FROM sqlite_master--"],
                    "cwe": "CWE-89",
                    "why": "Unsanitized ContentProvider projection parameters expose SQLite schema and internal tables via ContentProvider SQL injection.",
                })
                plan.append({
                    "kind": "provider_traversal",
                    "target": f"content://{auth}/..%2F",
                    "adb_args": ["shell", "content", "read", "--uri", f"content://{auth}/..%2Fshared_prefs%2F"],
                    "cwe": "CWE-22",
                    "why": "FileProvider / ContentProvider openFile() path normalization bugs allow reading arbitrary app-private files.",
                })
        elif kind == "service" and name and SAFE_TOKEN_RE.match(name):
            if mode == "maximum_destructive":
                plan.append({
                    "kind": "service",
                    "target": f"{package_name}/{name}",
                    "adb_args": ["shell", "am", "startservice", "-n", f"{package_name}/{name}"],
                    "cwe": "CWE-926",
                    "why": "Exported Service can execute background privileged logic when invoked by third-party apps.",
                })
        elif kind == "receiver" and name and SAFE_TOKEN_RE.match(name):
            if mode == "maximum_destructive":
                plan.append({
                    "kind": "receiver",
                    "target": f"{package_name}/{name}",
                    "adb_args": ["shell", "am", "broadcast", "-n", f"{package_name}/{name}"],
                    "cwe": "CWE-926",
                    "why": "Exported BroadcastReceiver processes untrusted external intents and may trigger sensitive state transitions.",
                })

    for uri in (deep_links or [])[:12]:
        u = str(uri or "").strip()
        if u and SAFE_TOKEN_RE.match(u):
            plan.append({
                "kind": "deeplink",
                "target": u,
                "adb_args": ["shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", u],
                "cwe": "CWE-939",
                "why": "Custom URI schemes / App Links accept untrusted input from browsers and other apps; validating routing and parameter handling prevents token theft or open redirects.",
            })
    return plan


def _detect_is_emulator(serial: str = "") -> bool:
    s = (serial or os.environ.get("ANDROID_SERIAL", "")).strip().lower()
    if s.startswith("emulator-"):
        return True
    _, qemu = _run_adb(["shell", "getprop", "ro.kernel.qemu"], timeout=4)
    return qemu.strip() == "1"


def action_status() -> dict[str, Any]:
    rc, st = _run_adb(["get-state"], timeout=6)
    connected = rc == 0 and st.strip() == "device"
    serial = os.environ.get("ANDROID_SERIAL", "")
    res: dict[str, Any] = {
        "adb_connected": connected,
        "serial": serial,
        "adb_socket": os.environ.get("ADB_SERVER_SOCKET", ""),
        "device_mode": os.environ.get("ARTEX_ANDROID_DEVICE_MODE", "auto"),
        "state": st.strip(),
    }
    if not connected:
        return res
    for key, prop in (
        ("model", "ro.product.model"),
        ("api_level", "ro.build.version.sdk"),
        ("android_release", "ro.build.version.release"),
        ("abilist", "ro.product.cpu.abilist"),
    ):
        _, val = _run_adb(["shell", "getprop", prop], timeout=4)
        res[key] = val.strip()
    is_emu = _detect_is_emulator(serial)
    res["is_emulator"] = is_emu
    res["device_kind"] = "avd" if is_emu else "physical"
    res["snapshots_supported"] = is_emu
    res["arm64_translation_ok"] = "arm64-v8a" in res.get("abilist", "").lower()
    _, id_out = _run_adb(["shell", "su -c id 2>/dev/null || id"], timeout=4)
    res["root_ok"] = "uid=0" in id_out
    _, pm_play = _run_adb(["shell", "pm", "path", "com.android.vending"], timeout=4)
    res["play_store_installed"] = "package:" in pm_play
    if is_emu:
        _, snap_out = _run_adb(["emu", "avd", "snapshot", "list"], timeout=6)
        res["snapshots"] = parse_snapshot_list(snap_out)
    else:
        res["snapshots"] = []
    return res


def action_acquire_playstore(package: str, out_dir: str) -> dict[str, Any]:
    if not PKG_RE.match(package):
        return {"error": f"invalid package name: {package}"}
    steps: list[dict[str, Any]] = []
    rc, pm_out = _run_adb(["shell", "pm", "path", package], timeout=8)
    if rc == 0 and "package:" in pm_out:
        out_p = Path(out_dir or ".").resolve() / f"apk_pulled_{package}"
        out_p.mkdir(parents=True, exist_ok=True)
        pulled: list[str] = []
        for ln in pm_out.splitlines():
            ln = ln.strip()
            if not ln.startswith("package:"):
                continue
            dev_path = ln.split("package:", 1)[1].strip()
            fname = Path(dev_path).name or "split.apk"
            local_p = out_p / fname
            if local_p.exists():
                parent_tag = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(dev_path).parent.name) or "alt"
                local_p = out_p / f"{parent_tag}_{fname}"
            local_file = str(local_p)
            prc, _ = _run_adb(["pull", dev_path, local_file], timeout=25)
            if prc == 0 and Path(local_file).exists():
                pulled.append(local_file)
        base_apk = next((f for f in pulled if Path(f).name == "base.apk"), pulled[0] if pulled else "")
        fp = fingerprint_apk_artifact(base_apk) if base_apk else {}
        steps.append({
            "phase": "Install/Proxy",
            "title": f"Pulled {len(pulled)} Play Store split APK(s) for {package}",
            "what": f"Located installed package {package} on the AVD and extracted base + split APKs to {out_p}.",
            "why_learn_note": "Play Store distributes modern apps as split APKs (base.apk + split_config.arm64_v8a.apk). Pulling directly from the AVD provides the exact production DEX and native JNI binaries for static & patch-diff auditing.",
            "cwe": "CWE-200",
            "command": f"adb shell pm path {package} && adb pull <apk_paths> {out_p}",
            "status": "success",
            "output_snippet": "\n".join(pulled),
        })
        return {
            "status": "installed_and_pulled",
            "package": package,
            "base_apk": base_apk,
            "pulled_files": pulled,
            "fingerprint": fp,
            "steps": steps,
        }

    # Not yet installed: launch Play Store details page so user (or logged-in session) can install.
    uri = f"market://details?id={package}"
    orc, oout = _run_adb(["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", uri], timeout=10)
    steps.append({
        "phase": "Install/Proxy",
        "title": f"Opened Play Store page for {package}",
        "what": f"Package {package} is not yet installed on the AVD; opened Play Store listing {uri}.",
        "why_learn_note": "Use Take Control in ARTEX Android Live UI to complete Google Play Store sign-in or click Install, then click 'Pull Installed APK' or re-run mobile_device_manage(action='acquire_playstore').",
        "command": f"adb shell am start -a android.intent.action.VIEW -d {shlex.quote(uri)}",
        "status": "info" if orc == 0 else "blocked",
        "output_snippet": oout[:400],
    })
    return {
        "status": "awaiting_playstore_install",
        "package": package,
        "playstore_uri": uri,
        "steps": steps,
    }


def _extract_split_bundle(bundle_path: Path, extract_dir: Path) -> list[Path]:
    """Safely extract .xapk / .apkm / .zip split-APK bundles with ZIP-slip & symlink protection."""
    extract_dir.mkdir(parents=True, exist_ok=True)
    resolved = extract_dir.resolve()
    apks: list[Path] = []
    with zipfile.ZipFile(bundle_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError(f"Symlink ZIP entry rejected: {info.filename}")
            norm = info.filename.replace("\\", "/").lstrip("/")
            if not norm.lower().endswith(".apk"):
                continue
            dest = (resolved / norm).resolve()
            if os.path.commonpath([str(resolved), str(dest)]) != str(resolved):
                raise ValueError(f"ZIP-slip path rejected: {info.filename}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_f, open(dest, "wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)
            apks.append(dest)
    return sorted(apks)


def _select_abi_compatible_apks(apks: list[Path]) -> list[Path]:
    """Filter split APKs to match the connected physical/AVD CPU ABI list when multiple arch splits exist."""
    if len(apks) <= 1:
        return apks
    rc, raw_abis = _run_adb(["shell", "getprop", "ro.product.cpu.abilist"], timeout=6)
    dev_abis = [a.strip().lower().replace("-", "_") for a in raw_abis.split(",") if a.strip()] if rc == 0 else []
    known_abis = ("arm64_v8a", "armeabi_v7a", "armeabi", "x86_64", "x86")
    selected: list[Path] = []
    for p in apks:
        lname = p.name.lower().replace("-", "_")
        matched_abi = next((ab for ab in known_abis if ab in lname), "")
        if not matched_abi or not dev_abis or matched_abi in dev_abis:
            selected.append(p)
    return selected or apks


def action_download_and_prepare(
    apk_url: str,
    out_dir: str,
    install_to_device: bool = False,
    allow_internal: bool = False,
) -> dict[str, Any]:
    url = (apk_url or "").strip()
    if not url:
        return {"error": "apk_url is required"}
    _check_ssrf_url(url, allow_internal=allow_internal)
    out_p = Path(out_dir or ".").resolve() / "apk_downloaded"
    out_p.mkdir(parents=True, exist_ok=True)
    parsed = urllib.parse.urlparse(url)
    base_name = Path(parsed.path).name or "target.apk"
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", base_name).strip("._") or "target.apk"
    if not safe_name.lower().endswith((".apk", ".xapk", ".apkm", ".zip")):
        safe_name += ".apk"
    local_path = out_p / safe_name

    req = urllib.request.Request(url, headers={"User-Agent": os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"})
    total = 0
    try:
        with _safe_urlopen(req, timeout=_scale_timeout(90), allow_internal=allow_internal) as resp, open(local_path, "wb") as fh:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_APK_DOWNLOAD_BYTES:
                    raise ValueError(f"APK download exceeds {MAX_APK_DOWNLOAD_BYTES} bytes limit")
                fh.write(chunk)
    except Exception:
        local_path.unlink(missing_ok=True)
        raise

    resolved_target: Path = local_path
    base_apk = str(local_path)
    extracted_apks: list[str] = []
    if safe_name.lower().endswith((".xapk", ".apkm", ".zip")):
        split_dir = out_p / (local_path.stem + "_splits")
        splits = _extract_split_bundle(local_path, split_dir)
        extracted_apks = [str(x) for x in splits]
        if splits:
            resolved_target = split_dir
            base_apk = next((str(x) for x in splits if x.name.lower() == "base.apk"), str(splits[0]))

    res: dict[str, Any] = {
        "status": "downloaded",
        "apk_url": url,
        "downloaded_path": str(local_path),
        "base_apk": base_apk,
        "downloaded_bytes": total,
        "split_apks": extracted_apks,
        "fingerprint": fingerprint_apk_artifact(base_apk) if Path(base_apk).is_file() else {},
    }
    if install_to_device:
        inst = action_prepare_apk(str(resolved_target), grant_perms=True)
        res["install"] = inst
        if inst.get("status") == "installed":
            res["status"] = "downloaded_and_installed"
    return res


def action_prepare_apk(apk_path: str, grant_perms: bool = True) -> dict[str, Any]:
    p = Path(apk_path)
    if not p.exists():
        return {"error": f"APK/dir not found: {apk_path}"}
    apks: list[Path] = []
    if p.is_dir():
        apks = _select_abi_compatible_apks(sorted(p.rglob("*.apk")))
        if not apks:
            return {"error": f"no .apk files in directory {apk_path}"}
    elif p.suffix.lower() in (".xapk", ".apkm", ".zip"):
        splits = _extract_split_bundle(p, p.parent / (p.stem + "_splits"))
        if not splits:
            return {"error": f"no .apk files found inside bundle {apk_path}"}
        apks = _select_abi_compatible_apks(splits)
    else:
        apks = [p]

    if len(apks) > 1:
        args = ["install-multiple", "-r"] + (["-g"] if grant_perms else []) + [str(x) for x in apks]
    else:
        args = ["install", "-r"] + (["-g"] if grant_perms else []) + [str(apks[0])]
    rc, out = _run_adb(args, timeout=60)
    dev = action_status()
    return {
        "status": "installed" if rc == 0 else "error",
        "returncode": rc,
        "output": out[:800],
        "apks_used": [str(x) for x in apks],
        "device_kind": dev.get("device_kind"),
        "root_ok": dev.get("root_ok", False),
        "gadget_repack_recommended": bool(dev.get("adb_connected") and not dev.get("root_ok")),
        "command": "adb " + " ".join(shlex.quote(a) for a in args),
    }


def action_dynamic_audit(
    apk_path: str,
    package: str,
    out_dir: str,
    mode: str,
    install_apk: bool,
    crawl_steps: int,
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    out_p = Path(out_dir or ".").resolve()
    out_p.mkdir(parents=True, exist_ok=True)

    dev = action_status()
    if not dev.get("adb_connected"):
        return {
            "status": "device_unavailable",
            "device": dev,
            "error": "No connected Android device found. Start Kali AVD or connect a rooted physical phone and click Sync in System Settings -> Android Lab.",
            "steps": steps,
        }

    # 1. Static fingerprint + surface extraction via existing apk_attack_pipeline when APK path provided
    fingerprint: dict[str, Any] = {}
    exported_components: list[dict[str, Any]] = []
    deep_links: list[str] = []
    if apk_path and Path(apk_path).exists():
        fingerprint = fingerprint_apk_artifact(apk_path)
        pipeline_py = Path(__file__).with_name("apk_attack_pipeline.py")
        if pipeline_py.exists():
            try:
                p_res = subprocess.run(
                    [sys.executable, str(pipeline_py), "--mode", "apk", "--apk", apk_path, "--out-dir", str(out_p / "static")],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=_scale_timeout(60),
                )
                if p_res.returncode == 0 and p_res.stdout.strip():
                    sdata = json.loads(p_res.stdout)
                    if not package:
                        package = str(sdata.get("package_name") or "")
                    exported_components = list(sdata.get("exported_components") or [])
                    deep_links = list(sdata.get("deep_links") or [])
            except Exception:
                pass
        steps.append({
            "phase": "Triage",
            "title": f"Fingerprinted {package or Path(apk_path).name} ({fingerprint.get('framework', 'android')})",
            "what": f"Detected framework={fingerprint.get('framework')}, ABIs={fingerprint.get('abis')}, DEX={fingerprint.get('dex_count')}, exported={len(exported_components)}, deep_links={len(deep_links)}.",
            "why_learn_note": "Checking framework (Flutter/RN/Xamarin/JNI) and native ABIs first tells you whether TLS verification lives in Java OkHttp/Conscrypt or native BoringSSL/libflutter.so, and confirms arm64-v8a execution via libndk_translation.",
            "cwe": "CWE-200",
            "status": "success",
        })

    if not package or not PKG_RE.match(package):
        return {
            "status": "missing_package",
            "device": dev,
            "fingerprint": fingerprint,
            "error": "Unable to resolve valid Android package name (pass package or apk_path).",
            "steps": steps,
        }

    # 2. Optional install (blocked under dry_run)
    if install_apk and apk_path and Path(apk_path).exists() and mode != "dry_run":
        inst = action_prepare_apk(apk_path, grant_perms=True)
        steps.append({
            "phase": "Install/Proxy",
            "title": f"Installed {package} on AVD",
            "what": f"Installed {Path(apk_path).name} with runtime permissions pre-granted (-r -g).",
            "why_learn_note": "Granting runtime permissions on install allows automated component and UI testing without blocking on Android permission popups.",
            "command": inst.get("command", ""),
            "status": "success" if inst.get("status") == "installed" else "blocked",
            "output_snippet": inst.get("output", ""),
        })

    # 3. Clear logcat ring before active run
    _run_adb(["logcat", "-c"], timeout=5)

    # 4. Launch app launcher activity & walk UI screens via uiautomator dump
    ui_screens: list[dict[str, Any]] = []
    if mode != "dry_run":
        lrc, lout = _run_adb(["shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"], timeout=10)
        steps.append({
            "phase": "UI Crawl",
            "title": f"Launched {package} main activity",
            "what": f"Started {package} launcher activity to observe initial startup traffic and UI hierarchy.",
            "why_learn_note": "Initial cold startup commonly triggers config fetches, feature-flag APIs, certificate pinning checks, and token refresh calls visible in ARTEX Traffic and Frida.",
            "command": f"adb shell monkey -p {package} -c android.intent.category.LAUNCHER 1",
            "status": "success" if lrc == 0 else "blocked",
            "output_snippet": lout[:300],
        })
        visited_labels: set[str] = set()
        try:
            for step_idx in range(min(max(crawl_steps, 0), 8)):
                _run_adb(["shell", "rm", "-f", "/sdcard/artex_ui.xml"], timeout=4)
                dump_rc, dump_out = _run_adb(["shell", "uiautomator", "dump", "/sdcard/artex_ui.xml"], timeout=10)
                if dump_rc != 0 and "dumped" not in dump_out.lower():
                    break
                rc_xml, xml_txt = _run_adb(["shell", "cat", "/sdcard/artex_ui.xml"], timeout=6)
                if rc_xml != 0 or "<hierarchy" not in xml_txt:
                    break
                nodes = parse_uiautomator_nodes(xml_txt)
                shot_path = out_p / f"screen_{step_idx + 1}.png"
                try:
                    raw_png = subprocess.check_output(_adb_base() + ["exec-out", "screencap", "-p"], timeout=_scale_timeout(6))
                    if raw_png.startswith(b"\x89PNG"):
                        shot_path.write_bytes(raw_png)
                except Exception:
                    pass
                ui_screens.append({"step": step_idx + 1, "interactive_nodes": len(nodes), "screenshot": str(shot_path) if shot_path.exists() else ""})
                # Pick a safe non-destructive clickable button not yet visited
                chosen = None
                for nd in nodes:
                    lbl = (nd.get("text") or nd.get("desc") or nd.get("resource_id") or "").strip()
                    low_lbl = lbl.lower()
                    if not nd.get("clickable") or not lbl or lbl in visited_labels:
                        continue
                    if mode != "maximum_destructive" and any(w in low_lbl for w in ("delete", "remove", "close account", "pay", "purchase", "transfer", "logout")):
                        continue
                    chosen = nd
                    visited_labels.add(lbl)
                    break
                if not chosen:
                    break
                cx, cy = int(chosen["cx"]), int(chosen["cy"])
                _run_adb(["shell", "input", "tap", str(cx), str(cy)], timeout=5)
                steps.append({
                    "phase": "UI Crawl",
                    "title": f"Tapped UI element '{chosen['text'] or chosen['desc'] or chosen['resource_id']}'",
                    "what": f"UIAutomator crawled screen #{step_idx + 1} and tapped ({cx}, {cy}) to discover additional views and backend API calls.",
                    "why_learn_note": "Driving real UI transitions exercises authenticated client flows that static URL regexes miss, feeding live API requests into ARTEX Traffic and CRSRuntime.",
                    "command": f"adb shell input tap {cx} {cy}",
                    "status": "success",
                    "touch_x": cx,
                    "touch_y": cy,
                })
        finally:
            _run_adb(["shell", "rm", "-f", "/sdcard/artex_ui.xml"], timeout=4)

    # 5. Exported component & Deep Link access-control audit (scaled by mode)
    comp_results: list[dict[str, Any]] = []
    if mode != "dry_run":
        comp_plan = synthesize_component_audit_plan(package, exported_components, deep_links, mode=mode)
        max_comp_exec = 50 if mode == "maximum_destructive" else 25
        for item in comp_plan[:max_comp_exec]:
            crc, cout = _run_adb(item["adb_args"], timeout=8)
            low = cout.lower()
            accessible = crc == 0 and "securityexception" not in low and "permission denial" not in low and "error:" not in low[:120]
            comp_results.append({
                "kind": item["kind"],
                "target": item["target"],
                "accessible": accessible,
                "cwe": item["cwe"],
                "output": cout[:300],
            })
            steps.append({
                "phase": "IPC/DeepLink" if not str(item["kind"]).startswith("provider") else "ContentProvider",
                "title": f"Audited exported {item['kind']}: {item['target']}",
                "what": f"Tested direct external invocation of {item['target']} ({'reachable without caller permission' if accessible else 'protected/denied'}).",
                "why_learn_note": item["why"],
                "cwe": item["cwe"],
                "command": "adb " + " ".join(shlex.quote(a) for a in item["adb_args"]),
                "status": "vuln_signal" if accessible else "info",
                "output_snippet": cout[:350],
                "component": item["target"],
            })

    # 6. Private app storage hygiene audit (via Magisk root)
    storage_files: list[str] = []
    storage_secret_hits: list[str] = []
    if dev.get("root_ok") and mode != "dry_run" and PKG_RE.match(package):
        find_inner = f"find /data/data/{shlex.quote(package)}/shared_prefs /data/data/{shlex.quote(package)}/databases /data/data/{shlex.quote(package)}/files -maxdepth 3 -type f 2>/dev/null"
        src_rc, src_out = _run_adb(
            ["shell", f"su -c {shlex.quote(find_inner)}"],
            timeout=8,
        )
        if src_rc == 0 and src_out.strip():
            storage_limit = 80 if mode == "maximum_destructive" else 40
            scan_file_limit = 35 if mode == "maximum_destructive" else 20
            storage_files = [ln.strip() for ln in src_out.splitlines() if ln.strip()][:storage_limit]
            # Read-only hygiene scan over XML/JSON/PLIST/SQLite for cleartext tokens (masked!)
            scan_exts = (".xml", ".json", ".properties") if mode != "maximum_destructive" else (".xml", ".json", ".properties", ".db", ".sqlite")
            for sf in [f for f in storage_files if f.lower().endswith(scan_exts)][:scan_file_limit]:
                if any(ch in sf for ch in ("\r", "\n", "\x00")):
                    continue
                head_inner = f"head -c 16384 {shlex.quote(sf)} 2>/dev/null"
                frc, fout = _run_adb(["shell", f"su -c {shlex.quote(head_inner)}"], timeout=5)
                if frc == 0 and fout:
                    for ln in fout.splitlines():
                        if SECRET_LINE_RE.search(ln):
                            storage_secret_hits.append(f"{Path(sf).name}: {_mask_secret_line(ln)}")
            steps.append({
                "phase": "Storage/Logcat",
                "title": f"Audited private storage ({len(storage_files)} files, {len(storage_secret_hits)} cleartext indicators)",
                "what": f"Enumerated /data/data/{package} shared_prefs, databases, and files via Magisk root for OWASP MASVS-STORAGE hygiene.",
                "why_learn_note": "Tokens, session cookies, or API keys written in plaintext SharedPreferences XML/SQLite instead of EncryptedSharedPreferences / Android Keystore are exposed on rooted devices or backups (CWE-312).",
                "cwe": "CWE-312",
                "command": f"adb shell \"su -c 'ls -la /data/data/{package}/shared_prefs /data/data/{package}/databases'\"",
                "status": "vuln_signal" if storage_secret_hits else "success",
                "output_snippet": "\n".join(storage_secret_hits[:12] or storage_files[:16]),
            })

    # 7. Logcat & Tombstone crash diagnostics
    logcat_tail = "600" if mode == "maximum_destructive" else "350"
    _, log_raw = _run_adb(["logcat", "-d", "-v", "time", "-t", logcat_tail], timeout=8)
    diag = parse_logcat_diagnostics(log_raw)
    if diag["secret_leak_indicators"] or diag["crash_lines"]:
        steps.append({
            "phase": "Crash/JNI" if diag["crash_lines"] else "Storage/Logcat",
            "title": f"Logcat diagnostics: {len(diag['crash_lines'])} crash line(s), {len(diag['secret_leak_indicators'])} log leak indicator(s)",
            "what": f"Analyzed recent device logcat frames; native crash libs={diag['crash_native_libs']}.",
            "why_learn_note": "Native SIGSEGV/SIGABRT crashes in lib/*.so during IPC or UI fuzzing indicate memory safety bugs to escalate into JNI binary triage; tokens in logcat violate OWASP MASVS-STORAGE (CWE-532).",
            "cwe": "CWE-119" if diag["crash_lines"] else "CWE-532",
            "command": f"adb logcat -d -v time -t {logcat_tail}",
            "status": "crash" if diag["crash_lines"] else "vuln_signal",
            "output_snippet": "\n".join((diag["crash_lines"][:10] + diag["secret_leak_indicators"][:6])),
        })

    return {
        "status": "completed",
        "package": package,
        "mode": mode,
        "device": dev,
        "fingerprint": fingerprint,
        "ui_screens": ui_screens,
        "component_audit": comp_results,
        "exported_components": exported_components,
        "deep_links": deep_links,
        "storage_files": storage_files,
        "storage_secret_hits": storage_secret_hits,
        "logcat_diagnostics": diag,
        "steps": steps,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="ARTEX Android AVD Dynamic Security Assessment Engine")
    ap.add_argument(
        "--action",
        required=True,
        choices=["status", "fingerprint", "acquire_playstore", "prepare_apk", "download_and_prepare", "configure_proxy", "snapshot", "uninstall", "dynamic_audit"],
    )
    ap.add_argument("--apk", default="")
    ap.add_argument("--apk-url", default="")
    ap.add_argument("--package", default="")
    ap.add_argument("--out-dir", default="")
    ap.add_argument("--mode", default="non_destructive")
    ap.add_argument("--proxy-addr", default="")
    ap.add_argument("--proxy-port", type=int, default=8788)
    ap.add_argument("--clear-proxy", action="store_true")
    ap.add_argument("--snapshot-op", default="list", choices=["list", "save", "load"])
    ap.add_argument("--snapshot-name", default="clean_rooted_base")
    ap.add_argument("--install-apk", action="store_true")
    ap.add_argument("--allow-internal-targets", action="store_true")
    ap.add_argument("--crawl-steps", type=int, default=4)
    args = ap.parse_args()

    if args.action == "status":
        out = action_status()
    elif args.action == "fingerprint":
        out = fingerprint_apk_artifact(args.apk)
    elif args.action == "acquire_playstore":
        out = action_acquire_playstore(args.package, args.out_dir)
    elif args.action == "prepare_apk":
        out = action_prepare_apk(args.apk)
    elif args.action == "download_and_prepare":
        out = action_download_and_prepare(
            args.apk_url,
            args.out_dir,
            install_to_device=bool(args.install_apk),
            allow_internal=bool(args.allow_internal_targets or _guard_allow_internal()),
        )
    elif args.action == "configure_proxy":
        if args.clear_proxy:
            rc, txt = _run_adb(["shell", "settings", "put", "global", "http_proxy", ":0"], timeout=8)
            out = {"status": "cleared" if rc == 0 else "error", "output": txt}
        else:
            raw_addr = args.proxy_addr.strip()
            addr = raw_addr or f"127.0.0.1:{args.proxy_port}"
            host_part = addr.rsplit(":", 1)[0].strip("[]").lower() if ":" in addr else addr.lower()
            is_loopback = host_part in ("", "127.0.0.1", "localhost", "::1")
            if is_loopback and 1 <= int(args.proxy_port) <= 65535:
                _run_adb(["reverse", f"tcp:{args.proxy_port}", f"tcp:{args.proxy_port}"], timeout=6)
            rc, txt = _run_adb(["shell", "settings", "put", "global", "http_proxy", addr], timeout=8)
            out = {"status": "configured" if rc == 0 else "error", "proxy": addr, "adb_reverse_used": is_loopback, "output": txt}
    elif args.action == "snapshot":
        if not _detect_is_emulator():
            if args.snapshot_op == "list":
                out = {"status": "ok", "snapshots_supported": False, "snapshots": []}
            else:
                out = {"status": "unsupported", "snapshots_supported": False, "error": "AVD snapshots require an emulator; connected device is physical hardware"}
        elif args.snapshot_op == "list":
            rc, txt = _run_adb(["emu", "avd", "snapshot", "list"], timeout=10)
            out = {"status": "ok" if rc == 0 else "error", "snapshots_supported": True, "snapshots": parse_snapshot_list(txt), "output": txt}
        else:
            if not SNAP_RE.match(args.snapshot_name):
                out = {"error": "invalid snapshot name"}
            else:
                rc, txt = _run_adb(["emu", "avd", "snapshot", args.snapshot_op, args.snapshot_name], timeout=25)
                out = {"status": "ok" if rc == 0 else "error", "snapshots_supported": True, "op": args.snapshot_op, "name": args.snapshot_name, "output": txt}
    elif args.action == "uninstall":
        if not PKG_RE.match(args.package):
            out = {"error": "invalid package name"}
        else:
            rc, txt = _run_adb(["uninstall", args.package], timeout=15)
            out = {"status": "uninstalled" if rc == 0 else "error", "output": txt}
    else:
        out = action_dynamic_audit(
            apk_path=args.apk,
            package=args.package,
            out_dir=args.out_dir,
            mode=args.mode,
            install_apk=args.install_apk,
            crawl_steps=args.crawl_steps,
        )

    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
