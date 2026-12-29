import os
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILLS_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
for sub in (
    "_common",
    "cloud-attack-methods/scripts",
    "cloud-k8s-hunting/scripts",
    "apk-reverse/scripts",
    "mini-program/scripts",
    "debugger/scripts",
    "build-engine/scripts",
    "forge/scripts",
):
    p = os.path.join(SKILLS_ROOT, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import artex_guard  # noqa: E402
import cloud_enum_pivot  # noqa: E402
import k8s_audit  # noqa: E402
import apk_attack_pipeline  # noqa: E402
import miniapp_unpack_deobf  # noqa: E402
import headless_debugger  # noqa: E402
import auto_harness_synth  # noqa: E402
import smt_solver  # noqa: E402


class TestM7CrossDomainParity(unittest.TestCase):
    def test_guarded_urlopen_accepts_proxy_and_skip_dns(self):
        class _DummyResp:
            status = 200
            def read(self, *_a):
                return b"ok"
            def __enter__(self):
                return self
            def __exit__(self, *_a):
                return False

        class _DummyOpener:
            def open(self, req, timeout=10.0):
                return _DummyResp()

        with patch("urllib.request.build_opener", return_value=_DummyOpener()) as m_build:
            with artex_guard.guarded_urlopen(
                "https://example.com/",
                proxy="http://127.0.0.1:8080",
                skip_dns=True,
                allow_internal=False,
            ) as r:
                self.assertEqual(r.read(), b"ok")
            handlers = m_build.call_args[0]
            self.assertTrue(any("ProxyHandler" in type(h).__name__ for h in handlers))

    def test_cloud_enum_pivot_pagination_past_8_roles(self):
        # Simulate 12 roles across 2 paginated ListRoles responses -> ensure none are dropped at 8!
        p1 = "".join(f"<Arn>arn:aws:iam::111122223333:role/r{i}</Arn>" for i in range(10))
        p2 = "".join(f"<Arn>arn:aws:iam::111122223333:role/r{i}</Arn>" for i in range(10, 12))

        def fake_get(url, creds, service, **_kw):
            if "Action=GetCallerIdentity" in url:
                return {"status": 200, "body": "<Arn>arn:aws:iam::111122223333:root</Arn>"}
            if "Action=ListRoles" in url and "Marker=" not in url:
                return {"status": 200, "body": f"<IsTruncated>true</IsTruncated><Marker>m2</Marker>{p1}"}
            if "Action=ListRoles" in url and "Marker=m2" in url:
                return {"status": 200, "body": f"<IsTruncated>false</IsTruncated>{p2}"}
            return {"status": 403, "body": ""}

        with patch.object(cloud_enum_pivot, "_aws_signed_get", side_effect=fake_get):
            res = cloud_enum_pivot.run_live_aws_sigv4_enum(
                {"AWS_ACCESS_KEY_ID": "AKIA_TEST", "AWS_SECRET_ACCESS_KEY": "SECRET_TEST"},
                max_depth=1,
            )
        self.assertEqual(len(res["discovered_roles"]), 12)

    def test_k8s_audit_kubelet_checks_bearer_token(self):
        seen_auth = []

        def fake_http_get(url, headers=None, timeout=5.0, method="GET", body=None, **_kw):
            auth = (headers or {}).get("Authorization", "")
            seen_auth.append(auth)
            if auth == "Bearer k8s-secret-tok" and url.endswith("/pods"):
                return {"url": url, "status": 200, "body": '{"kind":"PodList","items":[]}'}
            return {"url": url, "status": 401, "body": "Unauthorized"}

        with patch.object(k8s_audit, "_http_get", side_effect=fake_http_get):
            out = k8s_audit.audit_kubelet("10.0.0.5", bearer_token="k8s-secret-tok")
        self.assertTrue(out["pods_exposed"])
        self.assertFalse(out["unauth_pods_exposed"])
        self.assertEqual(out["auth_mode"], "bearer")
        self.assertIn("Bearer k8s-secret-tok", seen_auth)

    def test_apk_meta_inf_version_no_nameerror_and_frida_headers(self):
        with tempfile.TemporaryDirectory() as td:
            apk_p = os.path.join(td, "sample.apk")
            import zipfile
            with zipfile.ZipFile(apk_p, "w") as zf:
                zf.writestr("META-INF/com.example.lib.version", "1.2.3\n")
                zf.writestr("AndroidManifest.xml", '<manifest package="com.example.app" android:versionCode="1" android:versionName="1.0"></manifest>')
            res = apk_attack_pipeline.audit_apk(apk_p, out_dir=os.path.join(td, "work"))
            self.assertEqual(res["package_name"], "com.example.app")
            self.assertEqual(len(res["sdk_versions"]), 1)

        with patch("shutil.which", return_value="/usr/bin/frida"):
            class _Proc:
                returncode = 0
                stdout = "{'event': 'pin_bypass'}\n{'event': 'runtime_header', 'name': 'Authorization', 'value': 'Bearer jwt123'}\nhttps://api.example.com/v1/me\n"
                stderr = ""
            with patch("subprocess.run", return_value=_Proc()):
                fr = apk_attack_pipeline.run_adaptive_frida("com.example.app", work_dir=td)
            self.assertEqual(fr["captured_headers"].get("Authorization"), "Bearer jwt123")
            self.assertIn("https://api.example.com/v1/me", fr["captured_urls"])

    def test_miniapp_wxml_fallback_reconstruction(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "app.json"), "w", encoding="utf-8") as f:
                f.write('{"pages":["pages/index/index","pages/user/me"]}')
            with open(os.path.join(td, "page-frame.html"), "w", encoding="utf-8") as f:
                f.write("<script>var x='{{user.name}}';</script>")
            rec = miniapp_unpack_deobf._recover_wxml_fallback(td)
            self.assertEqual(rec, 2)
            self.assertTrue(os.path.isfile(os.path.join(td, "pages", "index", "index.wxml")))

    def test_headless_debugger_cdb_preserves_c0000409_and_av(self):
        r1 = headless_debugger.parse_cdb_output("Security check failure or stack buffer overrun - code c0000409\nrip=00007ff712345678")
        self.assertTrue(r1["crashed"])
        self.assertEqual(r1["signal"], "SIGABRT")

        r2 = headless_debugger.parse_cdb_output("Write access violation - code c0000005\nrax=41414141 rip=00007ff712345678")
        self.assertTrue(r2["crashed"])
        self.assertEqual(r2["signal"], "SIGSEGV")
        self.assertEqual(r2["primitive_class"], "ARBITRARY_WRITE")

        r3 = headless_debugger.parse_cdb_output("Write access violation - code c0000005\nrax=41414141 rip=41414141")
        self.assertEqual(r3["primitive_class"], "CODE_EXECUTION")

    def test_auto_harness_synth_keeps_objects_with_extra_sources(self):
        seen_cmds = []

        class _Proc:
            returncode = 0
            stdout = ""
            stderr = ""

        def fake_run(cmd, **kw):
            seen_cmds.append(cmd)
            return _Proc()

        with patch("subprocess.run", side_effect=fake_run):
            with tempfile.TemporaryDirectory() as td:
                auto_harness_synth.compile_and_link_harness(
                    os.path.join(td, "harness.c"),
                    os.path.join(td, "fuzz_bin"),
                    {"objects": ["obj/a.o"], "sources": ["src/a.c"], "include_dirs": [], "definitions": [], "libraries": []},
                    extra_sources=["src/extra.c"],
                )
        flat = " ".join(seen_cmds[0])
        self.assertIn("obj/a.o", flat)
        self.assertIn("src/extra.c", flat)

    def test_smt_solver_graceful_unavailable_when_z3_missing(self):
        orig = smt_solver.HAS_Z3
        try:
            smt_solver.HAS_Z3 = False
            out = smt_solver.solve_bitvector_constraints([{"name": "x", "bits": 32}], ["x == 1"])
            self.assertEqual(out["status"], "unavailable")
            self.assertFalse(out["satisfiable"])
        finally:
            smt_solver.HAS_Z3 = orig


if __name__ == "__main__":
    unittest.main()
