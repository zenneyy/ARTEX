import json
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import semantic_diff_engine as sde


class SemanticDiffEngineTests(unittest.TestCase):
    def test_detects_weakened_check_and_new_sink_regression(self):
        diff = """diff --git a/routes/admin.js b/routes/admin.js
--- a/routes/admin.js
+++ b/routes/admin.js
@@ -10,5 +10,6 @@ function handleUpdate(req, res) {
-  if (!req.user.isAdmin && !req.user.isOwner) return res.status(403).end();
+  if (!req.user) return res.status(401).end();
+  child_process.exec("convert " + req.body.filename);
   return res.json({ok: true});
 }
"""
        res = sde.analyze_diff(diff_text=diff, domain_kind="web_plugin")
        kinds = {f["finding_kind"] for f in res["findings"]}
        self.assertIn("weakened_check", kinds)
        self.assertIn("new_sink_regression", kinds)
        reg = [f for f in res["findings"] if f["finding_kind"] == "new_sink_regression"][0]
        self.assertEqual(reg["sink_class"], "CMDI")
        self.assertEqual(reg["draft_b_json"]["draft_kind"], "B_regression")

    def test_parse_unified_diff_preserves_leading_a_filename(self):
        diff = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,3 @@
+os.system(user_in)
"""
        hunks = sde.parse_unified_diff(diff)
        self.assertEqual(hunks[0]["file"], "app.py")

    def test_alpha_normalizes_minified_js(self):
        a = sde.alpha_normalize_code("if (!e.isAdmin && !t.owner) { return n; }", "javascript")
        b = sde.alpha_normalize_code("if (!a.isAdmin && !b.owner) { return x; }", "javascript")
        self.assertEqual(a, b)

    def test_openapi_schema_drift_and_security_removal(self):
        old_s = json.dumps({"paths": {"/api/users": {"post": {"security": [{"bearer": []}], "parameters": [{"name": "email", "required": True}]}}}})
        new_s = json.dumps({"paths": {"/api/users": {"post": {"parameters": [{"name": "email", "required": False}, {"name": "role", "required": False}]}}}})
        res = sde.analyze_diff(prev_schema=old_s, curr_schema=new_s)
        kinds = {f["finding_kind"] for f in res["findings"]}
        self.assertIn("weakened_check", kinds)
        self.assertIn("schema_drift", kinds)

    def test_cloud_k8s_ignores_comments_and_android_manifest_diffs(self):
        old_iac = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  securityContext:\n    privileged: false\n"
        new_iac = (
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n"
            "  # privileged: true (comment must not trigger)\n"
            "  // 0.0.0.0/0 (comment must not trigger)\n"
            "  securityContext:\n    privileged: true\n  hostPID: true\n"
        )
        iac_res = sde.analyze_diff(prev_iac=old_iac, curr_iac=new_iac)
        sinks = {f["sink_class"] for f in iac_res["findings"]}
        self.assertIn("PRIVILEGED_CONTAINER", sinks)
        self.assertIn("HOST_NAMESPACE_ESCAPE", sinks)
        self.assertNotIn("PUBLIC_ACL_OR_INGRESS", sinks)

        old_xml = '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application><activity android:name=".ExportedActivity" android:exported="false"/></application></manifest>'
        new_xml = '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true"><activity android:name=".ExportedActivity" android:exported="true"/></application></manifest>'
        apk_res = sde.analyze_diff(prev_manifest=old_xml, curr_manifest=new_xml)
        syms = {f["symbol_name"] for f in apk_res["findings"]}
        self.assertIn("activity:.ExportedActivity", syms)
        self.assertIn("application.debuggable", syms)

    def test_extension_manifest_widening_diff(self):
        prev_manifest = json.dumps({
            "manifest_version": 3,
            "name": "DemoExt",
            "permissions": ["storage"],
            "host_permissions": ["https://example.com/*"],
            "web_accessible_resources": [{"resources": ["ui.html"], "matches": ["https://example.com/*"]}],
        })
        curr_manifest = json.dumps({
            "manifest_version": 3,
            "name": "DemoExt",
            "permissions": ["storage", "cookies", "debugger"],
            "host_permissions": ["https://example.com/*", "<all_urls>"],
            "web_accessible_resources": [{"resources": ["*"], "matches": ["<all_urls>"]}],
            "externally_connectable": {"matches": ["https://*.attacker.example/*"]},
        })
        findings = sde.diff_extension_manifests(prev_manifest, curr_manifest, "manifest.json")
        self.assertTrue(findings, "expected extension_manifest_widening findings")
        for f in findings:
            self.assertEqual(f["finding_kind"], "extension_manifest_widening")
            self.assertEqual(f["domain_kind"], "browser_extension")
            self.assertIn("draft_a_json", f)
            self.assertIn("draft_b_json", f)
        syms = {f["symbol_name"] for f in findings}
        self.assertIn("permission:cookies", syms)
        self.assertIn("permission:debugger", syms)
        self.assertIn("web_accessible_resources", syms)


if __name__ == "__main__":
    unittest.main()
