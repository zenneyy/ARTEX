import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import semantic_diff_engine as sde  # noqa: E402


class TestSemanticDiffEnginePlan2B(unittest.TestCase):
    def test_tree_sitter_multiline_guard_weakening_and_comment_filter(self):
        diff = """diff --git a/handler.py b/handler.py
--- a/handler.py
+++ b/handler.py
@@ -1,8 +1,9 @@
 def handle_export(user, path):
-    if (user.is_admin and
-        user.is_authenticated):
+    if (user.is_authenticated):
+        # os.system("commented out sink must not trigger")
         return open(path).read()
     return ""
"""
        res = sde.analyze_diff(diff_text=diff, domain_kind="git_repo")
        kinds = {f["finding_kind"] for f in res["findings"]}
        self.assertIn("weakened_check", kinds)
        self.assertNotIn("new_sink_regression", kinds)
        wk = [f for f in res["findings"] if f["finding_kind"] == "weakened_check"][0]
        self.assertEqual(wk["symbol_name"], "handle_export")
        if sde._get_ts_parser("python") is not None:
            self.assertEqual(wk["ast_delta_json"]["analysis_mode"], "tree_sitter")
            self.assertIn("ast_node_delta", wk["ast_delta_json"])
        else:
            self.assertEqual(wk["ast_delta_json"]["analysis_mode"], "regex_fallback")

    def test_tree_sitter_c_ast_sanitizer_prevents_false_regression(self):
        diff = """diff --git a/copy.c b/copy.c
--- a/copy.c
+++ b/copy.c
@@ -1,5 +1,7 @@
 void f(char *dst, const char *src, size_t n) {
+    char *clean = sanitize(src);
+    memcpy(dst, clean, n);
 }
"""
        res = sde.analyze_diff(diff_text=diff, domain_kind="git_repo")
        kinds = {f["finding_kind"] for f in res["findings"]}
        self.assertNotIn("new_sink_regression", kinds)

    def test_regex_fallback_when_grammar_unavailable(self):
        # PHP grammar is not installed in default environment; must gracefully fall back without errors.
        diff = """diff --git a/admin.php b/admin.php
--- a/admin.php
+++ b/admin.php
@@ -1,4 +1,4 @@ function run_cmd($u, $c) {
-if (!current_user_can('manage_options')) wp_die('no');
+shell_exec($c);
"""
        res = sde.analyze_diff(diff_text=diff, domain_kind="web_plugin")
        kinds = {f["finding_kind"] for f in res["findings"]}
        self.assertIn("removed_guard", kinds)
        self.assertIn("new_sink_regression", kinds)
        for f in res["findings"]:
            self.assertEqual(f["ast_delta_json"]["analysis_mode"], "regex_fallback")

    def test_android_manifest_allowBackup_cleartext_and_grantUriPermissions(self):
        old_xml = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application android:allowBackup="false" android:usesCleartextTraffic="false">'
            '<provider android:name=".DocProvider" android:exported="false" android:grantUriPermissions="false"/>'
            '</application></manifest>'
        )
        new_xml = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application android:allowBackup="true" android:usesCleartextTraffic="true">'
            '<provider android:name=".DocProvider" android:exported="false" android:grantUriPermissions="true"/>'
            '</application></manifest>'
        )
        res = sde.analyze_diff(prev_manifest=old_xml, curr_manifest=new_xml)
        syms = {f["symbol_name"] for f in res["findings"]}
        self.assertIn("application.allowBackup", syms)
        self.assertIn("application.usesCleartextTraffic", syms)
        self.assertIn("provider:.DocProvider.grantUriPermissions", syms)

        # Also verify unified diff hunks modifying those attributes trigger diff_android_manifests.
        diff_manifest = """diff --git a/AndroidManifest.xml b/AndroidManifest.xml
--- a/AndroidManifest.xml
+++ b/AndroidManifest.xml
@@ -1,3 +1,3 @@
-<application android:allowBackup="false" android:usesCleartextTraffic="false">
+<application android:allowBackup="true" android:usesCleartextTraffic="true">
-<provider android:name=".DocProvider" android:grantUriPermissions="false"/>
+<provider android:name=".DocProvider" android:grantUriPermissions="true"/>
"""
        diff_res = sde.analyze_diff(diff_text=diff_manifest, domain_kind="android_apk")
        diff_syms = {f["symbol_name"] for f in diff_res["findings"]}
        self.assertIn("application.allowBackup", diff_syms)
        self.assertIn("application.usesCleartextTraffic", diff_syms)
        self.assertIn("provider:.DocProvider.grantUriPermissions", diff_syms)


if __name__ == "__main__":
    unittest.main()
