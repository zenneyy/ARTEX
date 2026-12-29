import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import cpg_analyzer  # noqa: E402
import cpg_graph_builder  # noqa: E402
import interprocedural_taint  # noqa: E402
import root_cause_analyzer  # noqa: E402
import slice_extractor  # noqa: E402
import suspicious_point_ranker  # noqa: E402
import taint_candidate_ranker  # noqa: E402
import tree_sitter_engine  # noqa: E402


class TestCPGTaintSuite(unittest.TestCase):
    def test_c_intra_and_interprocedural_taint_with_sanitizer_filter(self):
        vuln_c = """
#include <string.h>
void vuln_copy(char *user_buf) {
    char dst[32];
    strcpy(dst, user_buf);
}
int recv_packet(int fd, char *data) {
    recv(fd, data, 128, 0);
    char local_dst[32];
    strcpy(local_dst, data);
    vuln_copy(data);
    return 0;
}
"""
        safe_c = """
#include <stdio.h>
void safe_fmt(int fd, char *user_buf) {
    char dst[32];
    recv(fd, user_buf, 64, 0);
    snprintf(dst, sizeof(dst), "%s", user_buf);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            vp = os.path.join(tmp, "vuln.c")
            sp = os.path.join(tmp, "safe.c")
            with open(vp, "w", encoding="utf-8") as f:
                f.write(vuln_c)
            with open(sp, "w", encoding="utf-8") as f:
                f.write(safe_c)

            findings = cpg_analyzer.analyze_file(vp, "c")
            self.assertTrue(
                any(fd.sink_class == "MEMORY_CORRUPTION" and "strcpy" in fd.sink_text and not fd.sanitized for fd in findings),
                f"expected unsanitized strcpy MEMORY_CORRUPTION finding, got {findings}",
            )

            safe_findings = cpg_analyzer.analyze_file(sp, "c")
            self.assertEqual(
                [fd for fd in safe_findings if fd.sink_class == "MEMORY_CORRUPTION" and not fd.sanitized],
                [],
            )

            G, all_functions = cpg_graph_builder.build_call_graph(tmp, [vp])
            self.assertGreater(len(all_functions), 0)
            paths = interprocedural_taint.trace_interprocedural_paths(G)
            self.assertTrue(
                any(
                    p.get("sink_function") == "strcpy"
                    and p.get("call_chain") == ["recv_packet", "vuln_copy", "strcpy"]
                    for p in paths
                ),
                f"expected multi-hop interprocedural path recv_packet->vuln_copy->strcpy, got {paths}",
            )

            sinks_doc = interprocedural_taint.export_target_sinks(paths)
            self.assertEqual(sinks_doc["status"], "success")
            self.assertGreaterEqual(len(sinks_doc["target_sinks"]), 1)
            self.assertIn("sink_function", sinks_doc["target_sinks"][0])

    def test_python_polyglot_source_to_sink_detection(self):
        py_src = """
import subprocess
from flask import request
def handle():
    cmd = request.args.get("cmd")
    return subprocess.run(cmd, shell=True)
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "app.py")
            with open(p, "w", encoding="utf-8") as f:
                f.write(py_src)
            findings = cpg_analyzer.analyze_file(p, "python")
            self.assertTrue(
                any(fd.sink_class == "CODE_EXECUTION" and not fd.sanitized for fd in findings),
                f"expected Python CODE_EXECUTION finding, got {findings}",
            )

    def test_else_branch_does_not_bleed_sanitization_and_file_only_cli(self):
        c_src = """
#include <stdlib.h>
void handle(int mode, char *req) {
    char *cmd = getenv("CMD");
    if (mode == 1) {
        cmd = sanitize(cmd);
    } else {
        system(cmd);
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "branch.c")
            with open(p, "w", encoding="utf-8") as f:
                f.write(c_src)
            findings = cpg_analyzer.analyze_file(p, "c")
            self.assertTrue(
                any(not fd.sanitized and fd.sink_class == "CODE_EXECUTION" for fd in findings),
                f"else branch must not inherit if-branch sanitization: {findings}",
            )
            script = os.path.join(os.path.dirname(__file__), "..", "scripts", "cpg_analyzer.py")
            res = subprocess.run(
                [sys.executable, script, "--file", p],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=True,
            )
            doc = json.loads(res.stdout)
            self.assertEqual(doc["status"], "success")

    def test_constant_arg_breaks_taint_and_ranker_strips_sinks(self):
        c_src = """
#include <stdlib.h>
#include <string.h>
void helper(const char *s) {
    system(s);
}
int main(int argc, char **argv) {
    helper("echo fixed");
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "const_call.c")
            with open(p, "w", encoding="utf-8") as f:
                f.write(c_src)
            G, _ = cpg_graph_builder.build_call_graph(tmp, [p])
            paths = interprocedural_taint.trace_interprocedural_paths(G)
            self.assertEqual(paths, [])

        enr = taint_candidate_ranker.enrich_candidate_with_slices({
            "candidate_id": "T-1",
            "vuln_class": "CODE_EXECUTION",
            "sink_function": "execve",
            "call_chain": ["main", "src/a.c::parse_pkt", "execve"],
            "call_trace": [],
            "exploitability_score": 90,
        })
        self.assertEqual(enr["recommended_fuzz_target"], "parse_pkt")

    def test_slice_unlimited_depth_and_suspicious_ranker_bounds_order(self):
        c_src = """
#include <string.h>
void copy_buf(char *dst, const char *src, int n) {
    memcpy(dst, src, n);
    if (n < 64) {
        return;
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "bounds.c")
            with open(p, "w", encoding="utf-8") as f:
                f.write(c_src)
            sl = slice_extractor.ProgramSlicer(p).slice(4, direction="backward", max_depth=0)
            self.assertEqual(sl["status"], "success")
            self.assertIn(4, sl["slice_lines"])

            ranked = suspicious_point_ranker.SuspiciousPointRanker(target_file=p, language="c").rank(top_n=0)
            self.assertGreaterEqual(len(ranked["ranked_hypotheses"]), 1)
            hyp = ranked["ranked_hypotheses"][0]
            self.assertEqual(hyp["slicing_criterion"]["var"], "n")
            self.assertIn("Absence of strict bounds", hyp["rationale"])

            rc = root_cause_analyzer.RootCauseAnalyzer(p).analyze(4, "heap-buffer-overflow")
            self.assertEqual(rc["status"], "success")

    def test_nested_and_arrow_functions_in_js(self):
        js_src = """
const handler = (req) => {
    function inner(x) {
        return eval(x);
    }
    return inner(req.query.q);
};
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "app.js")
            with open(p, "w", encoding="utf-8") as f:
                f.write(js_src)
            parsed = tree_sitter_engine.SemanticASTParser(p).parse()
            names = [f["name"] for f in parsed["functions"]]
            self.assertIn("handler", names)
            self.assertIn("inner", names)


if __name__ == "__main__":
    unittest.main()
