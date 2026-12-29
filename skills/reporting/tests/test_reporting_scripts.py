import json
import os
import sys
import tempfile
import unittest

_SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from audit_reporter import AuditReporter, assemble_audit_package
from sarif_exporter import SarifExporter


class ReportingScriptsTest(unittest.TestCase):
    def test_audit_reporter_guards_none_and_non_numeric_cvss(self):
        findings = [
            {"id": "F-1", "name": "Null score", "severity": "high", "cvss": {"score": None}},
            {"id": "F-2", "name": "Bad string score", "severity": "medium", "cvss": {"score": "N/A"}},
            {"id": "F-3", "name": "NaN score", "severity": "low", "cvss": {"score": float("nan")}},
            {"id": "F-4", "name": "Numeric string score", "severity": "critical", "cvss": {"score": "9.8"}},
            {"id": "F-5", "name": "Scalar invalid cvss", "severity": "low", "cvss": "unknown"},
        ]
        reporter = AuditReporter(findings, {"target_name": "app", "task_id": "T-1"})
        scores = {item["id"]: item["cvss_score"] for item in reporter.enriched_findings}
        self.assertEqual(scores["F-4"], 9.8)
        for fid in ("F-1", "F-2", "F-3", "F-5"):
            self.assertIsInstance(scores[fid], float)
        md = reporter.generate_markdown()
        self.assertIn("9.8", md)
        self.assertIn("Findings Matrix", md)

    def test_sarif_exporter_preserves_caller_cwe_and_normalizes_paths(self):
        findings = [
            {
                "id": "S-1",
                "name": "Overflow",
                "class": "MEMORY_CORRUPTION",
                "severity": "critical",
                "file": "/app\\src\\vuln.c",
                "line": 12,
                "taint_path": [
                    {"file": "///opt\\src\\input.c", "line": 4, "label": "source"},
                    {"file": "/", "line": 12, "label": "sink"},
                ],
                "patch": "--- a/src/vuln.c\n+++ b/src/vuln.c",
            },
            {
                "id": "S-2",
                "name": "Reflected Cross-Site Scripting",
                "class": "GENERIC",
                "cwe": "CWE-79",
                "severity": "high",
                "file": "web/search.py",
                "line": 44,
            },
        ]
        doc = SarifExporter(findings).generate()
        res0 = doc["runs"][0]["results"][0]
        self.assertEqual(res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "app/src/vuln.c")
        hops = res0["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(hops[0]["location"]["physicalLocation"]["artifactLocation"]["uri"], "opt/src/input.c")
        self.assertEqual(hops[1]["location"]["physicalLocation"]["artifactLocation"]["uri"], "src/target.c")
        fix_uri = res0["fixes"][0]["artifactChanges"][0]["artifactLocation"]["uri"]
        self.assertEqual(fix_uri, "app/src/vuln.c")

        res1 = doc["runs"][0]["results"][1]
        self.assertEqual(res1["ruleId"], "ARTEX-CWE-79")
        self.assertEqual(res1["properties"]["cwe"], "CWE-79")
        rule_ids = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("ARTEX-CWE-79", rule_ids)

    def test_audit_reporter_fences_and_forward_slash_manifest_paths(self):
        findings = [
            {
                "id": "ARTEX-009",
                "name": "Web SSRF",
                "class": "SSRF",
                "cwe": "CWE-918",
                "severity": "high",
                "file": "https://target.example/fetch",
                "evidence": "GET /fetch?url=http://169.254.169.254/ HTTP/1.1",
                "pov_code": "curl -sS https://target.example/fetch",
                "patch": "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-fetch(u)\n+safe_fetch(u)",
            }
        ]
        md = AuditReporter(findings).generate_markdown()
        self.assertIn("```http", md)
        self.assertIn("```bash", md)
        self.assertNotIn("```c\nGET /fetch", md)
        with tempfile.TemporaryDirectory() as td:
            pkg = assemble_audit_package(findings, "", td)
            with open(pkg["manifest_file"], "r", encoding="utf-8") as mf:
                man = json.load(mf)
            item = man["items"][0]
            self.assertNotIn("\\", item["pov_file"])
            self.assertNotIn("\\", item["patch_file"])
            self.assertNotIn("\\", item["receipt_file"])


if __name__ == "__main__":
    unittest.main()
