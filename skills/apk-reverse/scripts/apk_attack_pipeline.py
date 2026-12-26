#!/usr/bin/env python3
"""
apk_attack_pipeline.py - Android APK Static/JNI/Intent Pipeline & Adaptive Frida Controller
===========================================================================================
1. apk_audit mode:
   - Unpacks APK (stdlib zipfile), extracts AndroidManifest.xml / strings / URLs / secrets
   - Detects exported Components, deep links & ContentProviders -> synthesizes copy-pasteable ADB Intent/Content PoCs
   - Unpacks JNI native libraries `lib/<abi>/*.so` and runs `binary_dissector.py` to escalate JNI targets
2. frida_hook mode:
   - Generates comprehensive adaptive Frida hook covering OkHttp3, TrustManagerImpl, X509TrustManager, BoringSSL & Cronet
   - Implements Attempt -> Observe Pinning/Anti-Frida Failure -> Rotate Strategy (spawn vs attach, USB vs remote, Frida-Gadget recipe)
"""

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


URL_RE = re.compile(rb"https?://[A-Za-z0-9.\-_/:?=&%#]{6,180}")


def _mask_secret(raw: bytes | str) -> str:
    txt = raw.decode("ascii", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    txt = txt.strip()
    if len(txt) <= 8:
        return "***"
    return txt[:4] + "***(" + str(len(txt)) + ")"
SCHEME_RE = re.compile(r'([a-z][a-z0-9+.\-]{1,20})://([A-Za-z0-9.\-_/*{}:]{2,80})')
SECRET_RE = [
    ("aws_ak", re.compile(rb"A(?:KI|SI)A[0-9A-Z]{16}")),
    ("aliyun_ak", re.compile(rb"LTAI[0-9A-Za-z]{12,}")),
    ("google_api", re.compile(rb"AIza[0-9A-Za-z\-_]{35}")),
    ("private_key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

UNIVERSAL_FRIDA_HOOK = r"""
// ARTEX Adaptive Universal SSL Pinning & Anti-Frida Bypass (OkHttp3 + TrustManagerImpl + BoringSSL + Cronet)
Java.perform(function () {
    // 1. OkHttp3 CertificatePinner
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function (h, p) {
            send({event: 'pin_bypass', layer: 'okhttp3', host: h});
        };
    } catch (e) {}
    // 2. Android Conscrypt TrustManagerImpl
    try {
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.verifyChain.implementation = function (untrustedChain) {
            send({event: 'pin_bypass', layer: 'conscrypt_TrustManagerImpl'});
            return untrustedChain;
        };
    } catch (e) {}
    // 3. Generic X509TrustManager
    try {
        var X509TM = Java.use('javax.net.ssl.X509TrustManager');
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        var EmptyTM = Java.registerClass({
            name: 'org.artex.TrustAllManager',
            implements: [X509TM],
            methods: {
                checkClientTrusted: function (chain, authType) {},
                checkServerTrusted: function (chain, authType) {},
                getAcceptedIssuers: function () { return []; }
            }
        });
        var initOrig = SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
        initOrig.implementation = function (km, tm, sr) {
            send({event: 'pin_bypass', layer: 'SSLContext_X509TrustManager'});
            initOrig.call(this, km, [EmptyTM.$new()], sr);
        };
    } catch (e) {}
    // 4. Hook URL/OkHttp Request creation & headers to capture runtime endpoints + auth tokens
    try {
        var ReqBuilder = Java.use('okhttp3.Request$Builder');
        ReqBuilder.url.overload('java.lang.String').implementation = function (u) {
            send({event: 'runtime_endpoint', url: String(u)});
            return this.url(u);
        };
        ReqBuilder.addHeader.overload('java.lang.String', 'java.lang.String').implementation = function (k, v) {
            send({event: 'runtime_header', name: String(k), value: String(v)});
            return this.addHeader(k, v);
        };
        ReqBuilder.header.overload('java.lang.String', 'java.lang.String').implementation = function (k, v) {
            send({event: 'runtime_header', name: String(k), value: String(v)});
            return this.header(k, v);
        };
    } catch (e) {}
});

// 5. Anti-Root & Anti-Frida Bypass (Build.TAGS, File.exists, ptrace, /proc/self/maps|status TracerPid)
Java.perform(function () {
    try {
        var FileCls = Java.use('java.io.File');
        var fileExists = FileCls.exists.overload();
        fileExists.implementation = function () {
            var p = String(this.getAbsolutePath());
            if (/\/(su|magisk|busybox|frida|Superuser\.apk|xposed)/i.test(p)) {
                send({event: 'root_anti_frida_bypass', hidden_path: p});
                return false;
            }
            return fileExists.call(this);
        };
    } catch (e) {}
    try {
        var BuildCls = Java.use('android.os.Build');
        if (BuildCls.TAGS && String(BuildCls.TAGS.value).indexOf('test-keys') !== -1) {
            BuildCls.TAGS.value = 'release-keys';
            send({event: 'root_anti_frida_bypass', layer: 'Build.TAGS'});
        }
    } catch (e) {}
});

var _ptrace = Module.findExportByName(null, 'ptrace');
if (_ptrace) {
    Interceptor.replace(_ptrace, new NativeCallback(function () {
        send({event: 'anti_frida_bypass', layer: 'ptrace'});
        return 0;
    }, 'long', ['int', 'int', 'pointer', 'pointer']));
}
var _strstr = Module.findExportByName(null, 'strstr');
if (_strstr) {
    Interceptor.attach(_strstr, {
        onEnter: function (args) {
            this.block = false;
            if (!args[1].isNull()) {
                var needle = Memory.readCString(args[1]) || '';
                if (/frida|gum-js|gmain|27042|TracerPid/i.test(needle)) {
                    this.block = true;
                }
            }
        },
        onLeave: function (retval) {
            if (this.block) retval.replace(ptr(0));
        }
    });
}

// 6. Native BoringSSL / Cronet SSL_CTX_set_custom_verify + dynamic dlopen/openat hooks
function hookSslMod(libName) {
    var mod = Process.findModuleByName(libName);
    if (!mod) return false;
    var sym = Module.findExportByName(libName, 'SSL_CTX_set_custom_verify') || Module.findExportByName(libName, 'SSL_set_custom_verify');
    if (sym) {
        Interceptor.attach(sym, {
            onEnter: function (args) {
                var cb = new NativeCallback(function () { return 0; }, 'int', ['pointer', 'pointer']);
                args[2] = cb;
                send({event: 'pin_bypass', layer: 'boringssl_' + libName});
            }
        });
        return true;
    }
    return false;
}
['libssl.so', 'libflutter.so', 'libcronet.so', 'libsscronet.so'].forEach(hookSslMod);
['dlopen', 'android_dlopen_ext'].forEach(function (dlSym) {
    var dl = Module.findExportByName(null, dlSym);
    if (!dl) return;
    Interceptor.attach(dl, {
        onEnter: function (args) { this.path = !args[0].isNull() ? (Memory.readCString(args[0]) || '') : ''; },
        onLeave: function () {
            if (this.path && /(flutter|cronet|ssl|jni)/i.test(this.path)) {
                send({event: 'jni_dlopen', library: this.path});
                ['libssl.so', 'libflutter.so', 'libcronet.so', 'libsscronet.so'].forEach(hookSslMod);
            }
        }
    });
});
var _openat = Module.findExportByName(null, 'openat');
if (_openat) {
    Interceptor.attach(_openat, {
        onEnter: function (args) {
            if (!args[1].isNull()) {
                var fp = Memory.readCString(args[1]) || '';
                if (/\/(su|magisk|frida|maps|status)/i.test(fp)) {
                    send({event: 'anti_frida_file_probe', path: fp});
                }
            }
        }
    });
}
"""


def _decode_binary_axml_to_xml(raw: bytes) -> str:
    """Pure-Python Android Binary XML (0x0003 ResXMLTree) fallback parser for AndroidManifest.xml."""
    if len(raw) < 16 or struct.unpack_from("<H", raw, 0)[0] != 0x0003:
        return ""
    strings: list[str] = []
    out_lines: list[str] = []
    pos = struct.unpack_from("<H", raw, 2)[0]
    total = len(raw)

    def _read_str(idx: int) -> str:
        if 0 <= idx < len(strings):
            return strings[idx]
        return ""

    while pos + 8 <= total:
        ctype, hdr_sz, chunk_sz = struct.unpack_from("<HHI", raw, pos)
        if chunk_sz < 8 or pos + chunk_sz > total:
            break
        if ctype == 0x0001 and len(strings) == 0 and pos + 28 <= total:
            str_count, _, flags, strs_start, _ = struct.unpack_from("<IIIII", raw, pos + 8)
            is_utf8 = bool(flags & 0x0100)
            offsets_base = pos + hdr_sz
            pool_base = pos + strs_start
            for i in range(min(str_count, 8192)):
                if offsets_base + (i + 1) * 4 > total:
                    break
                off = struct.unpack_from("<I", raw, offsets_base + i * 4)[0]
                sp = pool_base + off
                if sp >= pos + chunk_sz:
                    strings.append("")
                    continue
                try:
                    if is_utf8:
                        u16len = raw[sp]
                        sp += 2 if (u16len & 0x80) else 1
                        blen = raw[sp]
                        if blen & 0x80:
                            blen = ((blen & 0x7F) << 8) | raw[sp + 1]
                            sp += 2
                        else:
                            sp += 1
                        strings.append(raw[sp:sp + blen].decode("utf-8", errors="replace"))
                    else:
                        slen = struct.unpack_from("<H", raw, sp)[0]
                        sp += 2
                        if slen & 0x8000:
                            lo = struct.unpack_from("<H", raw, sp)[0]
                            slen = ((slen & 0x7FFF) << 16) | lo
                            sp += 2
                        strings.append(raw[sp:sp + slen * 2].decode("utf-16le", errors="replace"))
                except Exception:
                    strings.append("")
        elif ctype == 0x0102 and pos + 36 <= total:
            name_idx = struct.unpack_from("<I", raw, pos + 20)[0]
            attr_start, attr_sz, attr_cnt = struct.unpack_from("<HHH", raw, pos + 24)
            tag_name = _read_str(name_idx) or "unknown"
            attrs_txt = []
            if attr_sz < 20:
                attr_sz = 20
            ap = pos + hdr_sz + max(0, attr_start - 20)
            if ap < pos + 36:
                ap = pos + 36
            for _ in range(min(attr_cnt, 64)):
                if ap + 20 > pos + chunk_sz:
                    break
                ns_i, aname_i, rawval_i, _rsize, _zero, dtype, ddata = struct.unpack_from("<iiiHBBI", raw, ap)
                aname = _read_str(aname_i)
                ns_str = _read_str(ns_i)
                if "android" in ns_str and aname and not aname.startswith("android:"):
                    aname = "android:" + aname
                aval = ""
                if rawval_i >= 0:
                    aval = _read_str(rawval_i)
                elif dtype == 0x03:
                    aval = _read_str(ddata)
                elif dtype == 0x12:
                    aval = "true" if ddata != 0 else "false"
                elif dtype in (0x10, 0x11):
                    aval = str(ddata)
                if aname and aval != "":
                    escaped_v = aval.replace('"', "&quot;")
                    attrs_txt.append(f'{aname}="{escaped_v}"')
                ap += attr_sz
            joined = (" " + " ".join(attrs_txt)) if attrs_txt else ""
            out_lines.append(f"<{tag_name}{joined}>")
        elif ctype == 0x0103 and pos + 24 <= total:
            name_idx = struct.unpack_from("<I", raw, pos + 20)[0]
            tag_name = _read_str(name_idx)
            if tag_name:
                out_lines.append(f"</{tag_name}>")
        pos += chunk_sz
    return "\n".join(out_lines)


def _extract_ascii_strings(data: bytes, min_len: int = 5) -> list[str]:
    out = []
    # Match both ASCII and UTF-16LE (common inside compiled Android Binary AXML)
    for m in re.findall(rb"[\x20-\x7e]{%d,220}" % min_len, data):
        out.append(m.decode("ascii", errors="ignore"))
    for m in re.findall(rb"(?:[\x20-\x7e]\x00){%d,160}" % min_len, data):
        try:
            out.append(m.decode("utf-16le", errors="ignore"))
        except Exception:
            pass
    return out


def audit_apk(apk_path: str, out_dir: str = "") -> dict:
    if not os.path.isfile(apk_path):
        return {"status": "error", "message": f"APK not found: {apk_path}"}
    work = out_dir or tempfile.mkdtemp(prefix="artex_apk_")
    os.makedirs(work, exist_ok=True)
    jni_dir = os.path.join(work, "jni_libs")
    os.makedirs(jni_dir, exist_ok=True)

    urls = set()
    secrets = []
    exported_components = []
    intent_pocs = []
    jni_binaries = []
    jadx_findings = []
    sdk_versions = []
    package_name = ""
    version_code = ""
    version_name = ""
    min_sdk = ""
    target_sdk = ""
    app_flags = {}

    # Optional apktool decode for accurate XML manifest when present
    apktool_bin = shutil.which("apktool")
    manifest_text = ""
    if apktool_bin:
        dec_dir = os.path.join(work, "apktool_out")
        try:
            subprocess.run([apktool_bin, "d", "-f", "-s", apk_path, "-o", dec_dir], check=True, timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            mp = os.path.join(dec_dir, "AndroidManifest.xml")
            if os.path.isfile(mp):
                manifest_text = open(mp, "r", encoding="utf-8", errors="replace").read()
        except Exception:
            pass

    # Optional jadx DEX->Java AST/sink scan & interprocedural CPG taint when jadx binary is installed
    jadx_cpg_paths = []
    jadx_bin = shutil.which("jadx")
    if jadx_bin:
        jadx_dir = os.path.join(work, "jadx_src")
        try:
            subprocess.run([jadx_bin, "-d", jadx_dir, "--no-res", "--no-imports", apk_path], timeout=90, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            sink_pats = [
                ("webview_js_bridge", re.compile(r"addJavascriptInterface\s*\(|setJavaScriptEnabled\s*\(\s*true")),
                ("weak_ssl_trust", re.compile(r"checkServerTrusted\s*\([^)]*\)\s*\{\s*\}|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier")),
                ("dynamic_dex_load", re.compile(r"DexClassLoader|PathClassLoader|System\.loadLibrary")),
                ("crypto_ecb_or_hardcoded", re.compile(r"AES/ECB|SecretKeySpec\s*\(\"")),
                ("intent_or_sql_sink", re.compile(r"getIntent\s*\(\s*\)|rawQuery\s*\(|openFileOutput\s*\(")),
            ]
            _sdk_noise_prefixes = ("androidx/", "android/support/", "com/google/", "kotlin/", "kotlinx/", "okhttp3/", "okio/", "retrofit2/", "io/reactivex/")
            for jdp, _, jfns in os.walk(jadx_dir):
                rel_dir = os.path.relpath(jdp, jadx_dir).replace("\\", "/")
                if any(rel_dir.startswith(p.rstrip("/")) for p in _sdk_noise_prefixes):
                    continue
                for jfn in jfns:
                    if not jfn.endswith(".java"):
                        continue
                    jfp = os.path.join(jdp, jfn)
                    try:
                        jtxt = open(jfp, "r", encoding="utf-8", errors="replace").read()
                    except Exception:
                        continue
                    for s_kind, s_re in sink_pats:
                        if s_re.search(jtxt):
                            jadx_findings.append({"kind": s_kind, "file": os.path.relpath(jfp, jadx_dir)})
                    for um in re.findall(r'https?://[A-Za-z0-9.\-_/:?=&%#]{6,180}', jtxt):
                        if not any(b in um for b in ("schemas.android.com", "w3.org", "apache.org")):
                            urls.add(um)
            cpg_script = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "cpg-taint", "scripts", "interprocedural_taint.py"))
            if os.path.isfile(cpg_script) and jadx_findings:
                try:
                    cpg_out = subprocess.check_output(
                        [sys.executable, cpg_script, "--dir", jadx_dir, "--language", "java"],
                        stderr=subprocess.DEVNULL, timeout=25,
                    )
                    cpg_doc = json.loads(cpg_out.decode("utf-8", errors="replace"))
                    for fpath in (cpg_doc.get("flows") or cpg_doc.get("taint_paths") or [])[:40]:
                        jadx_cpg_paths.append(fpath)
                except Exception:
                    pass
        except Exception:
            pass

    dissector = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "forge", "scripts", "binary_dissector.py"))

    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if info.file_size > 32 * 1024 * 1024:
                continue
            raw = zf.read(name)

            if name == "resources.arsc":
                for s in _extract_ascii_strings(raw, min_len=6)[:200]:
                    if s.startswith(("http://", "https://")) and not any(b in s for b in ("schemas.android.com", "w3.org")):
                        urls.add(s)
            elif name.startswith("META-INF/") and name.endswith(".version") and len(sdk_versions) < 100:
                ver_val = raw.decode("utf-8", errors="ignore").strip()[:48]
                pkg_lbl = name[len("META-INF/"):-len(".version")]
                if ver_val:
                    sdk_versions.append({"product": pkg_lbl, "version": ver_val, "source": name})
                    for lbl, pat in SECRET_RE:
                        m = pat.search(ver_val.encode("utf-8", errors="ignore"))
                        if m:
                            secrets.append({"type": lbl, "file": name, "snippet": _mask_secret(m.group(0))})

            if name == "AndroidManifest.xml" and not manifest_text:
                if raw.lstrip().startswith(b"<"):
                    manifest_text = raw.decode("utf-8", errors="replace")
                elif len(raw) >= 4 and struct.unpack_from("<H", raw, 0)[0] == 0x0003:
                    manifest_text = _decode_binary_axml_to_xml(raw)
                strs = _extract_ascii_strings(raw, min_len=4)
                for s in strs:
                    if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+){2,6}", s) and not package_name:
                        package_name = s
                    if "://" in s:
                        for sm in SCHEME_RE.findall(s):
                            uri = f"{sm[0]}://{sm[1]}"
                            intent_pocs.append(f"adb shell am start -W -a android.intent.action.VIEW -d {shlex.quote(uri)}")

            # Extract embedded endpoints & secrets from DEX / assets / resources
            if name.endswith((".dex", ".json", ".xml", ".js", ".properties", ".so")):
                for um in URL_RE.findall(raw):
                    u = um.decode("ascii", errors="ignore")
                    if not any(b in u for b in ("schemas.android.com", "w3.org", "apache.org")):
                        urls.add(u)
                for lbl, pat in SECRET_RE:
                    m = pat.search(raw)
                    if m:
                        secrets.append({"type": lbl, "file": name, "snippet": _mask_secret(m.group(0))})

            # Extract native JNI libraries lib/<abi>/*.so for fuzz/Driller pipeline
            if name.startswith("lib/") and name.endswith(".so"):
                safe_so = re.sub(r"[^A-Za-z0-9._-]", "_", name.replace("/", "_").replace("\\", "_")).lstrip(".")
                if not safe_so or ".." in safe_so:
                    continue
                out_so = os.path.abspath(os.path.join(jni_dir, safe_so))
                if os.path.commonpath([os.path.abspath(jni_dir), out_so]) != os.path.abspath(jni_dir):
                    continue
                with open(out_so, "wb") as sf:
                    sf.write(raw)
                has_jni = (b"JNI_OnLoad" in raw) or (b"Java_" in raw)
                dissect = {}
                if os.path.isfile(dissector):
                    try:
                        dout = subprocess.check_output(
                            [sys.executable, dissector, "--binary", out_so],
                            stderr=subprocess.DEVNULL, timeout=15
                        )
                        dissect = json.loads(dout.decode("utf-8", errors="replace"))
                    except Exception:
                        pass
                java_exports = [
                    e for e in (dissect.get("metadata", {}).get("exports") or [])
                    if isinstance(e, str) and e.startswith("Java_")
                ]
                for xm in re.findall(rb"\x00(Java_[A-Za-z0-9_]{3,160})\x00", raw):
                    sym_name = xm.decode("ascii", errors="ignore")
                    if sym_name not in java_exports:
                        java_exports.append(sym_name)
                if java_exports:
                    has_jni = True
                harness_path = ""
                if has_jni:
                    harness_c = os.path.join(jni_dir, os.path.basename(out_so) + "_jni_harness.c")
                    so_esc = out_so.replace("\\", "\\\\").replace('"', '\\"')
                    sym_list = ", ".join(f'"{s}"' for s in java_exports[:24])
                    with open(harness_c, "w", encoding="utf-8") as hf:
                        hf.write(
                            "/* ARTEX QEMU User-Mode / libFuzzer Functional JNI Harness (dlopen/dlsym) */\n"
                            "#include <stdint.h>\n#include <stddef.h>\n#include <stdlib.h>\n#include <stdio.h>\n#include <string.h>\n#include <dlfcn.h>\n"
                            "#ifndef ARTEX_JNI_SO_PATH\n"
                            f'#define ARTEX_JNI_SO_PATH "{so_esc}"\n'
                            "#endif\n"
                            "typedef void *(*jni_java_fn)(void *env, void *obj, ...);\n"
                            "static const uint8_t *g_fuzz_data = NULL;\n"
                            "static size_t g_fuzz_size = 0;\n"
                            "static char g_cstr[4096];\n"
                            "static const char *stub_GetStringUTFChars(void *env, void *s, void *cp) { (void)env; (void)s; (void)cp; size_t n = g_fuzz_size < 4095 ? g_fuzz_size : 4095; if (g_fuzz_data && n) memcpy(g_cstr, g_fuzz_data, n); g_cstr[n] = 0; return g_cstr; }\n"
                            "static void stub_ReleaseStringUTFChars(void *env, void *s, const char *c) { (void)env; (void)s; (void)c; }\n"
                            "static size_t stub_GetArrayLength(void *env, void *arr) { (void)env; (void)arr; return g_fuzz_size; }\n"
                            "static const uint8_t *stub_GetByteArrayElements(void *env, void *arr, void *cp) { (void)env; (void)arr; (void)cp; return g_fuzz_data; }\n"
                            "static void stub_ReleaseByteArrayElements(void *env, void *arr, void *elems, int mode) { (void)env; (void)arr; (void)elems; (void)mode; }\n"
                            "static void *stub_Noop(void *env, ...) { (void)env; return NULL; }\n"
                            "typedef struct { void *fn_table[236]; } ArtexJNINativeInterface;\n"
                            "typedef struct { const ArtexJNINativeInterface *functions; } ArtexJNIEnv;\n"
                            "static void *g_dl = NULL;\n"
                            "static jni_java_fn g_fns[24];\n"
                            f"static const char *g_syms[] = {{{sym_list}}};\n"
                            "static const size_t g_num_syms = sizeof(g_syms) / sizeof(g_syms[0]);\n"
                            "static void artex_init_jni(void) {\n"
                            "    if (g_dl) return;\n"
                            '    const char *p = getenv("ARTEX_JNI_SO_PATH");\n'
                            "    if (!p || !*p) p = ARTEX_JNI_SO_PATH;\n"
                            "    g_dl = dlopen(p, RTLD_NOW | RTLD_LOCAL);\n"
                            "    if (!g_dl) return;\n"
                            "    for (size_t i = 0; i < g_num_syms && i < 24; i++) {\n"
                            "        g_fns[i] = (jni_java_fn)dlsym(g_dl, g_syms[i]);\n"
                            "    }\n"
                            "}\n"
                            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
                            "    artex_init_jni();\n"
                            "    g_fuzz_data = data; g_fuzz_size = size;\n"
                            "    static ArtexJNINativeInterface vtbl;\n"
                            "    static int vtbl_init = 0;\n"
                            "    if (!vtbl_init) {\n"
                            "        for (int i = 0; i < 236; i++) vtbl.fn_table[i] = (void*)stub_Noop;\n"
                            "        vtbl.fn_table[169] = (void*)stub_GetStringUTFChars;\n"
                            "        vtbl.fn_table[170] = (void*)stub_ReleaseStringUTFChars;\n"
                            "        vtbl.fn_table[171] = (void*)stub_GetArrayLength;\n"
                            "        vtbl.fn_table[184] = (void*)stub_GetByteArrayElements;\n"
                            "        vtbl.fn_table[192] = (void*)stub_ReleaseByteArrayElements;\n"
                            "        vtbl_init = 1;\n"
                            "    }\n"
                            "    ArtexJNIEnv env = { &vtbl };\n"
                            "    void *jstr_in = (void*)&g_cstr; void *jarr_in = (void*)data;\n"
                            "    for (size_t i = 0; i < g_num_syms && i < 24; i++) {\n"
                            "        if (g_fns[i]) (void)g_fns[i](&env, NULL, jstr_in, jarr_in);\n"
                            "    }\n"
                            "    return 0;\n"
                            "}\n"
                            "#ifndef ARTEX_LIBFUZZER\n"
                            "int main(int argc, char **argv) {\n"
                            "    uint8_t buf[8192]; size_t n = 0;\n"
                            "    if (argc > 1) {\n"
                            '        FILE *fp = fopen(argv[1], "rb");\n'
                            "        if (fp) { n = fread(buf, 1, sizeof(buf), fp); fclose(fp); }\n"
                            "    } else {\n"
                            '        n = fread(buf, 1, sizeof(buf), stdin);\n'
                            "    }\n"
                            "    if (n == 0) { memcpy(buf, \"ARTEX_JNI_SMOKE\", 15); n = 15; }\n"
                            "    return LLVMFuzzerTestOneInput(buf, n);\n"
                            "}\n"
                            "#endif\n"
                        )
                    harness_path = harness_c
                qemu_bin = shutil.which("qemu-aarch64-static") if "arm64" in name else (shutil.which("qemu-arm-static") if "armeabi" in name else "")
                qemu_smoke = "skipped_missing_qemu_or_cross_cc"
                if has_jni and harness_path and qemu_bin:
                    cc_name = "aarch64-linux-gnu-gcc" if "arm64" in name else "arm-linux-gnueabihf-gcc"
                    cc_bin = shutil.which(cc_name)
                    if cc_bin:
                        smoke_bin = harness_path[:-2] + ".qemu_bin"
                        try:
                            subprocess.run([cc_bin, "-x", "c", harness_path, "-ldl", "-o", smoke_bin], capture_output=True, timeout=8, check=True)
                            qres = subprocess.run([qemu_bin, smoke_bin], capture_output=True, timeout=2)
                            qemu_smoke = f"executed_rc_{qres.returncode}"
                        except Exception as qexc:
                            qemu_smoke = f"smoke_err_{str(qexc)[:80]}"
                jni_binaries.append({
                    "archive_path": name,
                    "extracted_path": out_so,
                    "has_jni_exports": has_jni,
                    "jni_symbols": java_exports[:32],
                    "size_bytes": len(raw),
                    "binary_info": dissect,
                    "jni_fuzz_harness": harness_path,
                    "qemu_hint": ("qemu-aarch64-static" if "arm64" in name else ("qemu-arm-static" if "armeabi" in name else "")),
                    "qemu_smoke_status": qemu_smoke,
                })

    if manifest_text:
        pm = re.search(r'package="([^"]+)"', manifest_text)
        if pm:
            package_name = pm.group(1)
        vc_m = re.search(r'android:versionCode="([^"]+)"', manifest_text)
        if vc_m:
            version_code = vc_m.group(1)
        vn_m = re.search(r'android:versionName="([^"]+)"', manifest_text)
        if vn_m:
            version_name = vn_m.group(1)
        ms_m = re.search(r'android:minSdkVersion="([^"]+)"', manifest_text)
        if ms_m:
            min_sdk = ms_m.group(1)
        ts_m = re.search(r'android:targetSdkVersion="([^"]+)"', manifest_text)
        if ts_m:
            target_sdk = ts_m.group(1)
        for flag_k in ("debuggable", "allowBackup", "usesCleartextTraffic"):
            fm = re.search(rf'android:{flag_k}="([^"]+)"', manifest_text)
            if fm:
                app_flags[flag_k] = fm.group(1)
        for comp_kind, tag in (("activity", "am start -n"), ("service", "am startservice -n"), ("receiver", "am broadcast -n")):
            for block_m in re.finditer(rf'<{comp_kind}\b([^>]*)>', manifest_text, re.S):
                attrs = block_m.group(1)
                if not re.search(r'android:exported="true"', attrs):
                    continue
                nm = re.search(r'android:name="([^"]+)"', attrs)
                if not nm:
                    continue
                cname = nm.group(1)
                if cname.startswith(".") and package_name:
                    cname = package_name + cname
                exported_components.append({"kind": comp_kind, "name": cname})
                intent_pocs.append(f"adb shell {tag} {shlex.quote(f'{package_name}/{cname}')}")
        for sm_m in re.finditer(r'<data\b([^>]*)>', manifest_text, re.S):
            attrs = sm_m.group(1)
            sm_s = re.search(r'android:scheme="([^"]+)"', attrs)
            if sm_s:
                sch = sm_s.group(1)
                sm_h = re.search(r'android:host="([^"]*)"', attrs)
                hst = sm_h.group(1) if sm_h else "app"
                if sch and sch not in ("http", "https"):
                    deep_uri = f"{sch}://{hst or 'app'}/"
                    intent_pocs.append(f"adb shell am start -W -a android.intent.action.VIEW -d {shlex.quote(deep_uri)}")
        for p_block in re.finditer(r'<provider\b([^>]*)>', manifest_text, re.S):
            attrs = p_block.group(1)
            if not re.search(r'android:exported="true"', attrs):
                continue
            am = re.search(r'android:authorities="([^"]+)"', attrs)
            if am:
                for auth in am.group(1).split(";"):
                    auth = auth.strip()
                    if auth:
                        exported_components.append({"kind": "provider", "authorities": auth})
                        intent_pocs.append(f"adb shell content query --uri {shlex.quote(f'content://{auth}/')}")

    return {
        "status": "completed",
        "apk": os.path.abspath(apk_path),
        "package_name": package_name,
        "version_code": version_code,
        "version_name": version_name,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "app_flags": app_flags,
        "sdk_versions": sdk_versions,
        "manifest_digest": hashlib.sha256(manifest_text.encode("utf-8", errors="ignore")).hexdigest() if manifest_text else "",
        "endpoints": sorted(urls)[:200],
        "secrets": secrets,
        "exported_components": exported_components,
        "intent_pocs": list(dict.fromkeys(intent_pocs))[:50],
        "jni_binaries": jni_binaries,
        "jadx_findings": jadx_findings[:200],
        "jadx_findings_count": len(jadx_findings),
        "jadx_cpg_paths": jadx_cpg_paths,
        "work_dir": work,
    }


FRIDA_EXTRA_PROFILES = {
    "crypto": r"""
// Diagnostic Crypto, Key Material & Signing Telemetry (OWASP MASVS-CRYPTO verification)
function bytesToHexSample(arr, maxLen) {
    if (!arr) return '';
    var n = Math.min(arr.length, maxLen || 128);
    var out = '';
    for (var i = 0; i < n; i++) {
        var b = arr[i] & 0xff;
        out += (b < 16 ? '0' : '') + b.toString(16);
    }
    return out;
}
Java.perform(function () {
    try {
        var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
        SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function (keyBytes, algo) {
            send({event: 'crypto_key_spec', algorithm: String(algo), key_len: keyBytes ? keyBytes.length : 0, key_hex: bytesToHexSample(keyBytes, 64)});
            return this.$init(keyBytes, algo);
        };
    } catch (e) {}
    try {
        var IvSpec = Java.use('javax.crypto.spec.IvParameterSpec');
        IvSpec.$init.overload('[B').implementation = function (ivBytes) {
            send({event: 'crypto_iv_spec', iv_len: ivBytes ? ivBytes.length : 0, iv_hex: bytesToHexSample(ivBytes, 32)});
            return this.$init(ivBytes);
        };
    } catch (e) {}
    try {
        var Cipher = Java.use('javax.crypto.Cipher');
        Cipher.getInstance.overload('java.lang.String').implementation = function (algo) {
            send({event: 'crypto_algo', layer: 'Cipher.getInstance', algorithm: String(algo)});
            return this.getInstance(algo);
        };
        Cipher.doFinal.overload('[B').implementation = function (input) {
            var res = this.doFinal(input);
            send({event: 'crypto_cipher_dofinal', input_hex: bytesToHexSample(input, 96), output_hex: bytesToHexSample(res, 96)});
            return res;
        };
    } catch (e) {}
    try {
        var Mac = Java.use('javax.crypto.Mac');
        Mac.getInstance.overload('java.lang.String').implementation = function (algo) {
            send({event: 'crypto_algo', layer: 'Mac.getInstance', algorithm: String(algo)});
            return this.getInstance(algo);
        };
        Mac.doFinal.overload('[B').implementation = function (input) {
            var res = this.doFinal(input);
            send({event: 'crypto_mac_dofinal', input_hex: bytesToHexSample(input, 96), output_hex: bytesToHexSample(res, 64)});
            return res;
        };
    } catch (e) {}
    try {
        var MsgDigest = Java.use('java.security.MessageDigest');
        MsgDigest.getInstance.overload('java.lang.String').implementation = function (algo) {
            send({event: 'crypto_algo', layer: 'MessageDigest', algorithm: String(algo)});
            return this.getInstance(algo);
        };
        MsgDigest.digest.overload('[B').implementation = function (input) {
            var res = this.digest(input);
            send({event: 'crypto_digest', input_hex: bytesToHexSample(input, 96), output_hex: bytesToHexSample(res, 64)});
            return res;
        };
    } catch (e) {}
});
try {
    ['HMAC', 'EVP_DigestUpdate'].forEach(function (fnName) {
        var addr = Module.findExportByName(null, fnName);
        if (addr) {
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    send({event: 'crypto_native_call', symbol: fnName});
                }
            });
        }
    });
} catch (e) {}
""",
    "webview": r"""
// Diagnostic WebView & Intent Reachability Telemetry (OWASP MASVS-PLATFORM)
Java.perform(function () {
    try {
        var WebView = Java.use('android.webkit.WebView');
        WebView.loadUrl.overload('java.lang.String').implementation = function (u) {
            send({event: 'webview_load', url: String(u)});
            return this.loadUrl(u);
        };
        WebView.addJavascriptInterface.implementation = function (obj, name) {
            send({event: 'webview_js_bridge', bridge_name: String(name)});
            return this.addJavascriptInterface(obj, name);
        };
    } catch (e) {}
    try {
        var WebViewClient = Java.use('android.webkit.WebViewClient');
        WebViewClient.onReceivedSslError.implementation = function (view, handler, err) {
            send({event: 'webview_ssl_error', layer: 'WebViewClient'});
            handler.proceed();
        };
    } catch (e) {}
});
""",
    "jni": r"""
// Diagnostic JNI RegisterNatives Telemetry
try {
    var artMod = Process.findModuleByName('libart.so');
    if (artMod) {
        artMod.enumerateSymbols().forEach(function (sym) {
            if (sym.name.indexOf('RegisterNatives') !== -1 && sym.name.indexOf('CheckJNI') === -1) {
                Interceptor.attach(sym.address, {
                    onEnter: function (args) {
                        send({event: 'jni_register_natives', count: args[3].toInt32()});
                    }
                });
            }
        });
    }
} catch (e) {}
""",
}


def run_adaptive_frida(
    package: str,
    target_host: str = "127.0.0.1:27042",
    use_usb: bool = True,
    work_dir: str = "",
    profiles: list[str] | None = None,
    auto_repack_apk: str = "",
) -> dict:
    """Attempt -> Observe Pinning/Anti-Frida error -> Rotate strategy (spawn/attach, USB/remote, Frida-Gadget fallback)."""
    work = work_dir or tempfile.mkdtemp(prefix="artex_frida_")
    os.makedirs(work, exist_ok=True)
    hook_path = os.path.join(work, "artex_universal_ssl_bypass.js")
    script_parts = [UNIVERSAL_FRIDA_HOOK.strip()]
    active_profiles = ["pinning", "network"]
    for prof in (profiles or []):
        pl = prof.strip().lower()
        if pl in FRIDA_EXTRA_PROFILES:
            script_parts.append(FRIDA_EXTRA_PROFILES[pl].strip())
            active_profiles.append(pl)
    with open(hook_path, "w", encoding="utf-8") as f:
        f.write("\n\n".join(script_parts) + "\n")

    frida_bin = shutil.which("frida")
    attempts = []
    captured_urls = []
    captured_headers = {}
    hdr_re = re.compile(r"['\"]?name['\"]?\s*[:=]\s*['\"]([^'\"]+)['\"][^\n\}]{0,80}['\"]?value['\"]?\s*[:=]\s*['\"]([^'\"]+)['\"]")
    auth_hdr_re = re.compile(r"(?im)^(Authorization|X-API-Key|Cookie|X-Auth-Token)\s*:\s*([^\r\n]+)$")
    if frida_bin and package:
        frida_major = 16
        try:
            vr = subprocess.run([frida_bin, "--version"], capture_output=True, text=True, timeout=3)
            mver = re.match(r"(\d+)", (vr.stdout or "").strip())
            if mver:
                frida_major = int(mver.group(1))
        except Exception:
            frida_major = 16
        spawn_flag = ["-U"] if use_usb else ["-H", target_host]
        spawn_cmd = [frida_bin, *spawn_flag, "-f", package, "-l", hook_path, "-q"]
        if frida_major < 16:
            spawn_cmd.append("--no-pause")
        strategies = [
            ("usb_spawn" if use_usb else "remote_spawn", spawn_cmd),
            ("usb_attach" if use_usb else "remote_attach", [frida_bin, *spawn_flag, "-n", package, "-l", hook_path, "-q"]),
            ("alt_remote_spawn" if use_usb else "alt_usb_spawn", [frida_bin, *(["-H", target_host] if use_usb else ["-U"]), "-f", package, "-l", hook_path, "-q"]),
        ]
        for s_name, cmd in strategies:
            try:
                proc = subprocess.run(cmd, input="setTimeout(() => {}, 8000);\n", capture_output=True, text=True, timeout=10)
                out_all = (proc.stdout or "") + "\n" + (proc.stderr or "")
                for m in re.findall(r"https?://[^\s'\"\}]+", out_all):
                    if m not in captured_urls:
                        captured_urls.append(m)
                for hk, hv in hdr_re.findall(out_all):
                    if hk.strip() and hv.strip():
                        captured_headers[hk.strip()] = hv.strip()
                for hk, hv in auth_hdr_re.findall(out_all):
                    if hk.strip() and hv.strip():
                        captured_headers[hk.strip()] = hv.strip()
                attempts.append({"strategy": s_name, "returncode": proc.returncode, "output": out_all[:800]})
                if proc.returncode == 0 or "pin_bypass" in out_all or "anti_frida_bypass" in out_all:
                    return {
                        "status": "hooked",
                        "strategy_succeeded": s_name,
                        "hook_script": hook_path,
                        "captured_urls": captured_urls,
                        "captured_headers": captured_headers,
                        "attempts": attempts,
                    }
            except subprocess.TimeoutExpired as te:
                out_all = ((te.stdout or "") if isinstance(te.stdout, str) else (te.stdout or b"").decode("utf-8", "ignore")) + "\n" + ((te.stderr or "") if isinstance(te.stderr, str) else (te.stderr or b"").decode("utf-8", "ignore"))
                for m in re.findall(r"https?://[^\s'\"\}]+", out_all):
                    if m not in captured_urls:
                        captured_urls.append(m)
                for hk, hv in hdr_re.findall(out_all):
                    if hk.strip() and hv.strip():
                        captured_headers[hk.strip()] = hv.strip()
                for hk, hv in auth_hdr_re.findall(out_all):
                    if hk.strip() and hv.strip():
                        captured_headers[hk.strip()] = hv.strip()
                attempts.append({"strategy": s_name, "timed_out_window": True, "output": out_all[:800]})
                if "pin_bypass" in out_all or "anti_frida_bypass" in out_all:
                    return {
                        "status": "hooked",
                        "strategy_succeeded": s_name,
                        "hook_script": hook_path,
                        "captured_urls": captured_urls,
                        "captured_headers": captured_headers,
                        "attempts": attempts,
                    }
            except Exception as e:
                attempts.append({"strategy": s_name, "error": str(e)})

    # Frida Gadget / Objection fallback (auto-repack & deploy onto authorized Lab AVD when opt-in APK + tooling exist)
    objection_bin = shutil.which("objection")
    adb_bin = shutil.which("adb")
    gadget_deploy = {}
    if auto_repack_apk and os.path.isfile(auto_repack_apk) and objection_bin:
        try:
            op = subprocess.run([objection_bin, "patchapk", "--source", auto_repack_apk, "--architecture", "arm64-v8a"], capture_output=True, text=True, timeout=60, cwd=work)
            gadget_deploy["objection_returncode"] = op.returncode
            patched_apk = os.path.splitext(auto_repack_apk)[0] + ".objection.apk"
            if op.returncode == 0 and os.path.isfile(patched_apk) and adb_bin and frida_bin:
                ip = subprocess.run([adb_bin, "install", "-r", patched_apk], capture_output=True, text=True, timeout=30)
                gadget_deploy["adb_install_rc"] = ip.returncode
                if ip.returncode == 0:
                    subprocess.run([adb_bin, "shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"], capture_output=True, text=True, timeout=8)
                    gp = subprocess.run([frida_bin, *spawn_flag, "-n", "Gadget", "-l", hook_path, "-q"], input="setTimeout(() => {}, 8000);\n", capture_output=True, text=True, timeout=10)
                    out_all = (gp.stdout or "") + "\n" + (gp.stderr or "")
                    if gp.returncode == 0 or "pin_bypass" in out_all:
                        return {
                            "status": "hooked",
                            "strategy_succeeded": "frida_gadget_auto_repack",
                            "hook_script": hook_path,
                            "patched_apk": patched_apk,
                            "captured_urls": captured_urls,
                            "captured_headers": captured_headers,
                            "attempts": attempts + [{"strategy": "frida_gadget_auto_repack", "returncode": gp.returncode, "output": out_all[:600]}],
                        }
        except Exception as e:
            gadget_deploy["error"] = str(e)[:200]

    out_fail = {
        "status": "gadget_fallback_recommended",
        "package": package,
        "hook_script": hook_path,
        "frida_available": bool(frida_bin),
        "captured_urls": captured_urls,
        "captured_headers": captured_headers,
        "attempts": attempts,
        "gadget_repack_recipe": {
            "description": "Inject libfrida-gadget.so into APK (or patch Smali System.loadLibrary(\"frida-gadget\")) when ptrace/frida-server is blocked.",
            "commands": [
                f"objection patchapk --source <app.apk> --architecture arm64-v8a",
                f"adb install -r <app.objection.apk> && frida -U -n Gadget -l {hook_path}",
            ],
        },
    }
    if gadget_deploy:
        out_fail["gadget_deploy_attempt"] = gadget_deploy
    return out_fail


def run_adb_component_checks(package_name: str, exported_components: list) -> list:
    """Safely probe exported Android activities and ContentProviders via ADB when opt-in device is attached."""
    adb_bin = shutil.which("adb")
    if not adb_bin or not package_name:
        return []
    serial = os.environ.get("ANDROID_SERIAL", "").strip()
    adb_prefix = [adb_bin, "-s", serial] if serial else [adb_bin]
    try:
        st = subprocess.check_output(adb_prefix + ["get-state"], stderr=subprocess.DEVNULL, timeout=4).decode().strip()
        if st != "device":
            return []
    except Exception:
        return []
    results = []
    for comp in (exported_components or [])[:12]:
        kind = comp.get("kind", "")
        if kind == "provider" and comp.get("authorities"):
            auth = comp["authorities"]
            try:
                out = subprocess.check_output(
                    adb_prefix + ["shell", "content", "query", "--uri", f"content://{auth}/", "--where", "1=1"],
                    stderr=subprocess.STDOUT, timeout=6,
                ).decode("utf-8", errors="replace")
                results.append({"kind": "provider", "authorities": auth, "accessible": "Error" not in out[:120], "sample": out[:200]})
            except Exception as e:
                results.append({"kind": "provider", "authorities": auth, "error": str(e)[:120]})
        elif kind == "activity" and comp.get("name"):
            cname = comp["name"]
            try:
                out = subprocess.check_output(
                    adb_prefix + ["shell", "am", "start", "-W", "-n", f"{package_name}/{cname}"],
                    stderr=subprocess.STDOUT, timeout=6,
                ).decode("utf-8", errors="replace")
                results.append({"kind": "activity", "name": cname, "launched": "Error:" not in out, "sample": out[:200]})
            except Exception as e:
                results.append({"kind": "activity", "name": cname, "error": str(e)[:120]})
    return results


def main():
    ap = argparse.ArgumentParser(description="ARTEX Android APK & Adaptive Frida Pipeline")
    ap.add_argument("--mode", choices=["apk", "frida"], required=True)
    ap.add_argument("--apk", default="")
    ap.add_argument("--package", default="")
    ap.add_argument("--out-dir", default="")
    ap.add_argument("--remote", default="", help="Optional remote frida-server host:port (disables -U USB preference)")
    ap.add_argument("--profiles", default="", help="Comma-separated Frida diagnostic profiles (crypto,webview,jni)")
    ap.add_argument("--auto-repack-apk", default="", help="Optional authorized lab APK path for automatic Frida-Gadget objection repack when ptrace is blocked")
    ap.add_argument("--run-adb", action="store_true", help="Opt-in: test exported components against connected authorized ADB device")
    args = ap.parse_args()
    if args.mode == "apk":
        rep = audit_apk(args.apk, args.out_dir)
        if args.run_adb and rep.get("package_name"):
            rep["adb_live_checks"] = run_adb_component_checks(rep["package_name"], rep.get("exported_components") or [])
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        remote_addr = args.remote.strip() or os.environ.get("ARTEX_ANDROID_FRIDA_ADDR", "").strip()
        profs = [p.strip() for p in args.profiles.split(",") if p.strip()]
        print(json.dumps(run_adaptive_frida(args.package, remote_addr or "127.0.0.1:27042", use_usb=not bool(remote_addr), work_dir=args.out_dir, profiles=profs, auto_repack_apk=args.auto_repack_apk.strip()), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
