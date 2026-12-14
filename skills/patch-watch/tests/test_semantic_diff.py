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

    def test_cloud_k8s_and_android_manifest_diffs(self):
        old_iac = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  securityContext:\n    privileged: false\n"
        new_iac = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  securityContext:\n    privileged: true\n  hostPID: true\n"
        iac_res = sde.analyze_diff(prev_iac=old_iac, curr_iac=new_iac)
        sinks = {f["sink_class"] for f in iac_res["findings"]}
        self.assertIn("PRIVILEGED_CONTAINER", sinks)
        self.assertIn("HOST_NAMESPACE_ESCAPE", sinks)

        old_xml = '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application><activity android:name=".ExportedActivity" android:exported="false"/></application></manifest>'
        new_xml = '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true"><activity android:name=".ExportedActivity" android:exported="true"/></application></manifest>'
        apk_res = sde.analyze_diff(prev_manifest=old_xml, curr_manifest=new_xml)
        syms = {f["symbol_name"] for f in apk_res["findings"]}
        self.assertIn("activity:.ExportedActivity", syms)
        self.assertIn("application.debuggable", syms)


if __name__ == "__main__":
    unittest.main()
