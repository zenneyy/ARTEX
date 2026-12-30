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

    def test_compile_commands_flags_and_polyglot_params(self):
        with tempfile.TemporaryDirectory() as tmp:
            inc_dir = os.path.join(tmp, "include")
            os.makedirs(inc_dir, exist_ok=True)
            hdr_p = os.path.join(inc_dir, "helpers.h")
            with open(hdr_p, "w", encoding="utf-8") as f:
                f.write("static inline void hdr_sink(char *d, const char *s) { strcpy(d, s); }\n")
            src_p = os.path.join(tmp, "app.c")
            with open(src_p, "w", encoding="utf-8") as f:
                f.write(
                    '#include "helpers.h"\n'
                    "int main(int argc, char **argv) {\n"
                    "    char buf[16];\n"
                    "#ifdef ENABLE_VULN\n"
                    "    DANGEROUS_ALIAS(buf, argv[1]);\n"
                    "#else\n"
                    "    return 0;\n"
                    "#endif\n"
                    "    return 0;\n"
                    "}\n"
                )
            go_p = os.path.join(tmp, "svc.go")
            with open(go_p, "w", encoding="utf-8") as f:
                f.write("package main\nfunc handleReq(host, path string, port int) {\n    http.Get(host)\n}\n")

            cc_path = os.path.join(tmp, "compile_commands.json")
            with open(cc_path, "w", encoding="utf-8") as f:
                json.dump([
                    {
                        "directory": tmp,
                        "file": "app.c",
                        "arguments": [
                            "clang", "-I", "include", "-DENABLE_VULN=1", "-DDANGEROUS_ALIAS=hdr_sink",
                            "-Xclang", "-load", "-Xclang", "/tmp/evil.so", ";rm -rf /", "-c", "app.c"
                        ],
                    }
                ], f)

            cc = cpg_graph_builder.parse_compile_commands(cc_path, tmp)
            self.assertIn(os.path.abspath(inc_dir), cc["include_dirs"])
            self.assertIn("ENABLE_VULN=1", cc["definitions"])
            self.assertIn("DANGEROUS_ALIAS=hdr_sink", cc["definitions"])
            self.assertFalse(any("evil.so" in d or ";" in d for d in cc["definitions"] + cc["include_dirs"]))

            G, _ = cpg_graph_builder.build_call_graph(
                tmp, cc["sources"], include_dirs=cc["include_dirs"], definitions=cc["definitions"], per_file_flags=cc["per_file"]
            )
            self.assertTrue(G.has_node("hdr_sink"))
            self.assertTrue(G.has_edge("main", "hdr_sink"))

            poly = cpg_graph_builder._extract_polyglot_functions(go_p)
            self.assertEqual(len(poly), 1)
            self.assertEqual([p["name"] for p in poly[0]["parameters"]], ["host", "path", "port"])
            self.assertEqual(poly[0]["parameters"][0]["type"], "string")

    def test_variable_and_dominator_aware_sanitizer_validation(self):
        c_src = """
#include <stdlib.h>
void sink_pair(char *x, char *y) {
    system(y);
}
void sink_first(char *x, char *y) {
    system(x);
}
int handler_unrelated_san(int mode) {
    char *a = getenv("A");
    char *b = getenv("B");
    a = sanitize(a);
    sink_pair(a, b);
    return 0;
}
int handler_non_dom_branch(int mode) {
    char *cmd = getenv("CMD");
    if (mode == 1) {
        cmd = sanitize(cmd);
    }
    sink_first(cmd, "ok");
    return 0;
}
int handler_dom_san(void) {
    char *cmd = getenv("CMD");
    cmd = sanitize(cmd);
    sink_first(cmd, "ok");
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "dom_san.c")
            with open(p, "w", encoding="utf-8") as f:
                f.write(c_src)
            G, _ = cpg_graph_builder.build_call_graph(tmp, [p])
            paths = interprocedural_taint.trace_interprocedural_paths(G)

            unrel = [c for c in paths if c["source_function"] == "handler_unrelated_san" and c["sink_function"] == "system"]
            self.assertTrue(unrel, f"expected path for handler_unrelated_san, got {paths}")
            self.assertFalse(unrel[0]["is_sanitized"], "sanitizing unrelated 'a' must NOT suppress tainted 'b'")

            nondom = [c for c in paths if c["source_function"] == "handler_non_dom_branch" and c["sink_function"] == "system"]
            self.assertTrue(nondom, f"expected path for handler_non_dom_branch, got {paths}")
            self.assertFalse(nondom[0]["is_sanitized"], "non-dominating if-branch sanitizer must NOT suppress sink")

            dom = [c for c in paths if c["source_function"] == "handler_dom_san" and c["sink_function"] == "system"]
            self.assertTrue(dom, f"expected path for handler_dom_san, got {paths}")
            self.assertTrue(dom[0]["is_sanitized"], "dominating sanitizer on flowing variable must mark path sanitized")

    def test_multifile_backward_slicing_root_cause(self):
        entry_c = """
#include <stdlib.h>
void mid_forward(char *dst, const char *src, int len);
int main(int argc, char **argv) {
    char out[16];
    int n = atoi(argv[1]);
    mid_forward(out, argv[2], n);
    return 0;
}
"""
        mid_c = """
void sink_copy(char *dst, const char *src, int count);
void mid_forward(char *dst, const char *src, int len) {
    sink_copy(dst, src, len);
}
"""
        sink_c = """
#include <string.h>
void sink_copy(char *dst, const char *src, int count) {
    memcpy(dst, src, count);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            ep = os.path.join(tmp, "entry.c")
            mp = os.path.join(tmp, "mid.c")
            sp = os.path.join(tmp, "sink.c")
            for path, content in ((ep, entry_c), (mp, mid_c), (sp, sink_c)):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)
            G, _ = cpg_graph_builder.build_call_graph(tmp, [ep, mp, sp])
            cg_json = os.path.join(tmp, "cpg_graph.json")
            with open(cg_json, "w", encoding="utf-8") as f:
                json.dump({"graph_data": cpg_graph_builder.nx.node_link_data(G, edges="links")}, f)

            rc = root_cause_analyzer.RootCauseAnalyzer(sp, cpg_graph_path=cg_json).analyze(4, "heap-buffer-overflow", "count")
            self.assertEqual(rc["status"], "success")
            self.assertTrue(rc["is_interprocedural"])
            self.assertIn("mid_forward", rc["callers"])
            self.assertIn("main", rc["callers"])
            self.assertEqual(os.path.abspath(rc["root_cause_location"]["file"]), os.path.abspath(ep), f"rc={rc}")
            self.assertIn("atoi", rc["root_cause_location"]["statement"])
            self.assertGreaterEqual(len(rc["dataflow"]), 2)


if __name__ == "__main__":
    unittest.main()
