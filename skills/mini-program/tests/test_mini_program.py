import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import miniapp_unpack_deobf  # noqa: E402
import wxapkg_fixture  # noqa: E402
import wxapkg_safe  # noqa: E402


class TestMiniProgramSuite(unittest.TestCase):
    def test_wxapkg_extract_and_traversal_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok_pkg = os.path.join(tmp, "ok.wxapkg")
            with open(ok_pkg, "wb") as f:
                f.write(wxapkg_fixture.build(wxapkg_fixture.sample_files()))
            out_ok = os.path.join(tmp, "unpacked")
            res = miniapp_unpack_deobf.unpack_and_deobfuscate(ok_pkg, out_ok)
            self.assertTrue(res.get("ok"), f"unpack failed: {res}")
            self.assertTrue((res.get("extracted") or {}).get("ok"))
            self.assertTrue(os.path.exists(os.path.join(res["source_dir"], "app.json")))

            # Negative control: path traversal names must be rejected by sanitize_name and parse_wxapkg
            with self.assertRaises(wxapkg_safe.PkgError):
                wxapkg_safe.sanitize_name("../../etc/passwd")

            evil_pkg = os.path.join(tmp, "evil.wxapkg")
            with open(evil_pkg, "wb") as f:
                f.write(wxapkg_fixture.build(wxapkg_fixture.evil_files()))
            with open(evil_pkg, "rb") as f:
                evil_bytes = f.read()
            with self.assertRaises(wxapkg_safe.PkgError):
                wxapkg_safe.parse_wxapkg(evil_bytes)

    def test_deobf_and_quality_gate(self):
        obf = 'var a = "\\x61\\x64\\x6d\\x69\\x6e"; var b = "ok_" + "yes"; var n = 0x10;'
        clean, stats = miniapp_unpack_deobf.deobfuscate_js_source(obf)
        self.assertIn("admin", clean)
        self.assertIn("ok_yes", clean)
        self.assertGreater(stats.get("hex_escapes", 0) + stats.get("string_folds", 0), 0)

        with tempfile.TemporaryDirectory() as tmp:
            ok_dir = os.path.join(tmp, "app")
            os.makedirs(os.path.join(ok_dir, "pages", "index"), exist_ok=True)
            with open(os.path.join(ok_dir, "app.json"), "w", encoding="utf-8") as f:
                f.write('{"pages":["pages/index/index"]}')
            with open(os.path.join(ok_dir, "app.js"), "w", encoding="utf-8") as f:
                f.write('App({onLaunch: function() { wx.request({url: "https://api.example.com/v1/user"}); }})')
            with open(os.path.join(ok_dir, "pages", "index", "index.js"), "w", encoding="utf-8") as f:
                f.write('Page({data:{}, onLoad(){ console.log("hi"); }})')
            with open(os.path.join(ok_dir, "pages", "index", "index.wxml"), "w", encoding="utf-8") as f:
                f.write('<view>Home</view>')
            qg_script = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "quality_gate.py"))
            proc = subprocess.run([sys.executable, qg_script, "--dir", ok_dir], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_quality_gate_rejects_placeholder_gaming_and_missing_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub_dir = os.path.join(tmp, "stub_app")
            os.makedirs(os.path.join(stub_dir, "pages", "index"), exist_ok=True)
            with open(os.path.join(stub_dir, "app.json"), "w", encoding="utf-8") as f:
                f.write('{"pages":["pages/index/index"]}')
            with open(os.path.join(stub_dir, "pages", "index", "index.wxml"), "w", encoding="utf-8") as f:
                f.write('<!-- ARTEX fallback reconstructed template -->\n<view><text data-reconstructed="1">{{x}}</text></view>')
            with open(os.path.join(stub_dir, "pages", "index", "index.js"), "w", encoding="utf-8") as f:
                f.write('Page({ data: {} })')
            qg_script = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "quality_gate.py"))
            proc = subprocess.run([sys.executable, qg_script, "--dir", stub_dir], capture_output=True, text=True, check=False)
            import json
            res = json.loads(proc.stdout)
            self.assertLess(res["score"], 50.0)
            self.assertEqual(res["metrics"]["wxml_real_nonempty"], 0)

            nocfg_dir = os.path.join(tmp, "nocfg")
            os.makedirs(os.path.join(nocfg_dir, "pages", "index"), exist_ok=True)
            with open(os.path.join(nocfg_dir, "pages", "index", "index.wxml"), "w", encoding="utf-8") as f:
                f.write('<view>{{real}}</view>')
            with open(os.path.join(nocfg_dir, "pages", "index", "index.js"), "w", encoding="utf-8") as f:
                f.write('Page({data:{real:1}, onLoad(){ wx.request({url:"https://a.invalid"}); }})')
            proc2 = subprocess.run([sys.executable, qg_script, "--dir", nocfg_dir], capture_output=True, text=True, check=False)
            self.assertEqual(proc2.returncode, 1)

    def test_deobf_banner_protection_sinks_and_wxapkg_hardening(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "app.wxapkg")
            with open(pkg, "wb") as f:
                f.write(wxapkg_fixture.build(wxapkg_fixture.sample_files()))
            out_dir = os.path.join(tmp, "out")
            # Simulate external synchrony/webcrack printing banner to stdout without writing output file
            fake_proc = subprocess.CompletedProcess(["synchrony"], 0, stdout="synchrony v2.4.5 - banner\n", stderr="")
            with patch("shutil.which", side_effect=lambda name: "/usr/bin/synchrony" if name == "synchrony" else None), \
                 patch("subprocess.run", return_value=fake_proc):
                res = miniapp_unpack_deobf.unpack_and_deobfuscate(pkg, out_dir)
            self.assertTrue(res["ok"])
            app_svc = open(os.path.join(res["source_dir"], "app-service.js"), encoding="utf-8").read()
            self.assertNotIn("synchrony v2.4.5 - banner", app_svc)
            self.assertIn("wx.request", app_svc)
            self.assertGreater(res["sink_summary"].get("wx_request", 0), 0)

        # Non-ASCII AppID must raise PkgError(bad_appid), not ValueError/TypeError
        enc_small = wxapkg_fixture.encrypt(b"\xbe" + b"\x00" * 12 + b"\xed" + b"\x00" * 20, "wx1234567890abcdef")
        with self.assertRaises(wxapkg_safe.PkgError) as cm:
            wxapkg_safe.decrypt_v1mmwx(enc_small, "wx测试appid12345")
        self.assertEqual(cm.exception.code, "bad_appid")

        # Sub-14B decrypted payload must raise PkgError(bad_plain), not IndexError
        with self.assertRaises(wxapkg_safe.PkgError):
            wxapkg_safe.decrypt_v1mmwx(b"V1MMWX" + b"\x00" * 1024, "wx1234567890abcdef")


if __name__ == "__main__":
    unittest.main()
