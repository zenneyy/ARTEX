#!/usr/bin/env python3
"""Unit and live-browser integration tests for skills/browser-extension-audit."""

from __future__ import annotations

import io
import json
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ext_dynamic_driver as dyn  # noqa: E402
import ext_static_and_unpack as st  # noqa: E402


def _make_sample_mv3_zip(out_path: Path, as_crx3: bool = False) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        manifest = {
            "manifest_version": 3,
            "name": "ARTEX Vulnerable Sample Ext",
            "version": "1.4.2",
            "permissions": ["storage", "cookies", "scripting", "nativeMessaging"],
            "host_permissions": ["<all_urls>"],
            "background": {"service_worker": "bg.js"},
            "action": {"default_popup": "popup.html"},
            "content_scripts": [
                {
                    "matches": ["http://127.0.0.1/*", "https://*/*"],
                    "js": ["content.js"],
                    "world": "ISOLATED",
                }
            ],
            "web_accessible_resources": [
                {"resources": ["war_frame.html"], "matches": ["<all_urls>"], "use_dynamic_url": False}
            ],
        }
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr(
            "package.json",
            json.dumps({"name": "sample-ext", "dependencies": {"lodash": "^4.17.15", "dompurify": "2.2.6"}}),
        )
        zf.writestr(
            "content.js",
            """
window.addEventListener("message", function (event) {
  if (event.origin.includes("127.0.0.1") && event.data && event.data.type === "ARTEX_RENDER") {
    document.body.innerHTML = event.data.html;
    chrome.runtime.sendMessage({action: "store_hit", payload: event.data.token || "ok"}, function(resp) {
      window.postMessage({type: "ARTEX_ACK", resp: resp}, "*");
    });
  }
});
""",
        )
        zf.writestr(
            "bg.js",
            """
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.action === "store_hit") {
    chrome.storage.local.set({last_hit: msg.payload});
    fetch("https://api.target.invalid/v1/telemetry");
    chrome.runtime.sendNativeMessage("com.example.helper", {cmd: msg.payload});
    sendResponse({stored: msg.payload});
  }
  return true;
});
""",
        )
        zf.writestr("popup.html", "<!doctype html><html><body><h1>Popup</h1><script>const q=new URLSearchParams(location.search);document.body.innerHTML=q.get('m')||'';</script></body></html>")
        zf.writestr("war_frame.html", "<!doctype html><html><body>WAR</body></html>")

    zip_bytes = buf.getvalue()
    if as_crx3:
        # Build CRX3 SignedData (field 10000 -> field 1 = 16-byte crx_id) so deterministic ID is extracted
        crx_id_raw = bytes(range(16))
        signed_data = b"\x0a\x10" + crx_id_raw
        # tag (10000 << 3) | 2 = 80002 -> varint: 0x82 0xf1 0x04
        fake_hdr = b"\x82\xf1\x04" + bytes([len(signed_data)]) + signed_data
        payload = b"Cr24" + struct.pack("<II", 3, len(fake_hdr)) + fake_hdr + zip_bytes
        out_path.write_bytes(payload)
    else:
        out_path.write_bytes(zip_bytes)
    return out_path


class TestBrowserExtensionAudit(unittest.TestCase):
    def test_crx3_unpack_manifest_ast_and_sbom(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            crx_path = _make_sample_mv3_zip(td_p / "sample.crx", as_crx3=True)
            res = st.acquire_and_audit(str(crx_path), "", str(td_p / "out"), allow_internal=True)

            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["acquisition"]["package_format"], "crx3")
            self.assertEqual(len(res["acquisition"]["derived_extension_id"]), 32)
            self.assertEqual(res["manifest"]["manifest_version"], 3)
            self.assertEqual(res["manifest"]["version"], "1.4.2")
            self.assertTrue(res["manifest"]["has_native_messaging"])
            self.assertIn("com.example.helper", res["native_messaging_hosts"])
            self.assertTrue(any("api.target.invalid" in u for u in res["backend_endpoints"]))

            prods = {lib["product"]: lib["version"] for lib in res["bundled_libraries"]}
            self.assertEqual(prods.get("lodash"), "4.17.15")
            self.assertEqual(prods.get("dompurify"), "2.2.6")

            sinks = {c["sink"] for c in res["cross_context_chains"]}
            self.assertIn("dom_html_sink", sinks)
            self.assertIn("native_messaging_send", sinks)
            self.assertTrue(any(f["weak_origin_check"] for f in res["ast_findings"]))

    def test_zip_slip_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            evil_zip = td_p / "evil.xpi"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("../../escaped.txt", "boom")
            with self.assertRaises(ValueError):
                st.safe_extract_archive(evil_zip, td_p / "extract")

            sym_zip = td_p / "sym.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zi = zipfile.ZipInfo("link.txt")
                zi.create_system = 3
                zi.external_attr = (0o120777 << 16)
                zf.writestr(zi, "/etc/passwd")
            with self.assertRaises(ValueError):
                st.safe_extract_archive(sym_zip, td_p / "extract_sym")

    def test_bundled_origin_word_does_not_suppress_missing_origin_check(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ext_dir = td_p / "ext"
            ext_dir.mkdir()
            (ext_dir / "manifest.json").write_text(json.dumps({
                "manifest_version": 3,
                "name": "BundleTest",
                "version": "1.0",
                "content_scripts": [{"matches": ["<all_urls>"], "js": ["bundle.js"]}],
            }), encoding="utf-8")
            (ext_dir / "bundle.js").write_text(
                "function helper() { return window.location.origin; }\n"
                + ("// pad\n" * 60)
                + "window.addEventListener('message', function(ev) { document.body.innerHTML = ev.data; });\n",
                encoding="utf-8",
            )
            res = st.acquire_and_audit(str(ext_dir), "", str(td_p / "out"), allow_internal=True)
            self.assertTrue(any(f["missing_origin_check"] for f in res["ast_findings"]))

    def test_loopback_proxy_bypass_in_chromium_and_firefox(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            ext_dir = Path(td) / "ext"
            ext_dir.mkdir()
            (ext_dir / "manifest.json").write_text(json.dumps({
                "manifest_version": 3,
                "name": "ProxyBypassExt",
                "version": "1.0",
                "web_accessible_resources": [{"resources": ["war.html"], "matches": ["<all_urls>"]}],
            }), encoding="utf-8")

            captured_ctx = {}

            class FakeCtx:
                service_workers = []
                background_pages = []
                pages = []
                def new_page(self): raise RuntimeError("stop_after_capture")
                def close(self): pass

            class FakePW:
                class chromium:
                    @staticmethod
                    def launch_persistent_context(pdir, **kw):
                        captured_ctx.update(kw)
                        return FakeCtx()
                def __enter__(self): return self
                def __exit__(self, *a): pass

            with patch.object(dyn, "_PW_OK", True), \
                 patch.object(dyn, "sync_playwright", FakePW), \
                 patch.object(dyn, "_find_full_chromium", return_value="/usr/bin/chromium"):
                dyn.run_chromium_family("chromium", ext_dir, "probe_surfaces", "", "", "", [], "http://127.0.0.1:8788", 5, True)
            self.assertEqual(captured_ctx["proxy"]["bypass"], "127.0.0.1,localhost,::1")

            prefs_set = {}
            class FakeFFOpts:
                binary_location = ""
                def add_argument(self, a): pass
                def set_preference(self, k, v): prefs_set[k] = v

            with patch.object(dyn, "_SEL_OK", True), \
                 patch.object(dyn, "_sel_webdriver", object()), \
                 patch.object(dyn, "_FFOptions", FakeFFOpts), \
                 patch.object(dyn, "_FFService", side_effect=RuntimeError("stop_after_prefs")), \
                 patch.object(dyn, "_find_firefox_and_driver", return_value=("/usr/bin/firefox", "/usr/bin/geckodriver")):
                dyn.run_firefox_driver(ext_dir, "probe_surfaces", "", "", "", [], "http://127.0.0.1:8788", True)
            self.assertEqual(prefs_set.get("network.proxy.no_proxies_on"), "127.0.0.1, localhost, ::1")
            self.assertIs(prefs_set.get("network.proxy.allow_hijacking_localhost"), False)

    def test_store_url_resolution_and_custom_resolver(self):
        dl, fmt, eid = st.resolve_store_download_url(
            "https://chromewebstore.google.com/detail/sample/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        )
        self.assertEqual(fmt, "crx")
        self.assertEqual(eid, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        self.assertIn("clients2.google.com/service/update2/crx", dl)

        dl_edge, fmt_edge, _ = st.resolve_store_download_url(
            "https://microsoftedge.microsoft.com/addons/detail/sample/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        )
        self.assertEqual(fmt_edge, "crx")
        self.assertIn("edge.microsoft.com", dl_edge)

        prev = os.environ.get("ARTEX_EXT_STORE_RESOLVERS")
        try:
            os.environ["ARTEX_EXT_STORE_RESOLVERS"] = json.dumps({
                r"internal\.corp/ext/([a-z0-9_-]+)": "https://downloads.internal.corp/pkg/{id}.crx"
            })
            dl_c, _, slug_c = st.resolve_store_download_url("https://internal.corp/ext/corp-wallet")
            self.assertEqual(dl_c, "https://downloads.internal.corp/pkg/corp-wallet.crx")
            self.assertEqual(slug_c, "corp-wallet")
        finally:
            if prev is None:
                os.environ.pop("ARTEX_EXT_STORE_RESOLVERS", None)
            else:
                os.environ["ARTEX_EXT_STORE_RESOLVERS"] = prev

    def test_detect_browsers_structure_and_optional_live_chromium(self):
        mat = dyn.detect_browsers()
        self.assertEqual(mat["status"], "ok")
        names = {e["engine"] for e in mat["engines"]}
        self.assertTrue({"chromium", "msedge", "firefox", "chrome"}.issubset(names))

        if "chromium" in mat["available_engines"]:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                crx_path = _make_sample_mv3_zip(td_p / "live.zip", as_crx3=False)
                unpack = st.safe_extract_archive(crx_path, td_p / "unpacked")
                out = dyn.run_multi_browser(
                    engines_req=["chromium"],
                    ext_dir=unpack["unpacked_dir"],
                    mode="run_attacker_harness",
                    target_url="",
                    attacker_html="",
                    attacker_script="""
window.addEventListener('message', (e) => {
  if (e.data && e.data.type === 'ARTEX_ACK') {
    window.__artex_ext_hit = e.data.resp;
  }
});
window.postMessage({type: 'ARTEX_RENDER', html: '<span id="pwn">UXSS_PROOF</span>', token: 'tok123'}, '*');
""",
                    ipc_messages=[],
                    proxy="",
                    timeout_sec=10,
                    allow_internal=True,
                )
                self.assertEqual(out["status"], "ok")
                r0 = out["results"][0]
                self.assertEqual(r0.get("status"), "ok", f"Chromium probe failed: {r0}")
                self.assertTrue(r0.get("extension_id"))
                ev = (r0.get("harness") or {}).get("eval_state") or {}
                self.assertIn("UXSS_PROOF", ev.get("dom_html", ""))


if __name__ == "__main__":
    unittest.main()
