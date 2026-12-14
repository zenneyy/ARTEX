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


if __name__ == "__main__":
    unittest.main()
