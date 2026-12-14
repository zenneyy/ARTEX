import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import cpg_analyzer  # noqa: E402
import cpg_graph_builder  # noqa: E402
import interprocedural_taint  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
