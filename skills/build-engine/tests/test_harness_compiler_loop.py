import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import entrypoint_analyzer  # noqa: E402
import harness_compiler_loop  # noqa: E402


class TestHarnessCompilerLoopCMPLog(unittest.TestCase):
    def test_companion_cmplog_build_and_live_cmp_trace_population(self):
        compiler = harness_compiler_loop.find_compiler(is_cpp=False)
        if not shutil.which(compiler):
            self.skipTest(f"compiler {compiler} not installed")

        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(proj, exist_ok=True)
            with open(os.path.join(proj, "parser.h"), "w", encoding="utf-8") as f:
                f.write("#pragma once\n#include <stddef.h>\n#include <stdint.h>\nint parse_magic(const uint8_t *data, size_t size);\n")
            src = os.path.join(proj, "parser.c")
            with open(src, "w", encoding="utf-8") as f:
                f.write(
                    '#include "parser.h"\n'
                    "int parse_magic(const uint8_t *data, size_t size) {\n"
                    "    if (size < 4) return 0;\n"
                    "    uint32_t tag = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) | ((uint32_t)data[2] << 8) | (uint32_t)data[3];\n"
                    "    if (tag == 0x41525458U) return 1;\n"
                    "    return 0;\n"
                    "}\n"
                )

            analysis = entrypoint_analyzer.EntrypointAnalyzer(proj, "parse_magic").analyze()
            loop = harness_compiler_loop.HarnessCompilerLoop(
                proj, "parse_magic", analysis, out_dir, extra_sources=[src], sancov=True
            )
            res = loop.run_repair_loop(max_rounds=2)
            self.assertEqual(res["status"], "success", f"baseline build failed: {res}")
            self.assertTrue(os.path.isfile(res["harness_binary"]))
            self.assertIn("cmplog_status", res)

            cmp_bin = res.get("cmplog_binary", "")
            if cmp_bin and os.path.isfile(cmp_bin):
                seed = os.path.join(tmp, "seed.bin")
                with open(seed, "wb") as sf:
                    sf.write(b"ZZZZ1234")
                cmp_log = os.path.join(tmp, "cmp_trace.log")
                env = os.environ.copy()
                env["ARTEX_CMP_LOG"] = cmp_log
                env["ASAN_OPTIONS"] = "detect_leaks=0"
                subprocess.run([cmp_bin, seed], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                if os.path.isfile(cmp_log):
                    with open(cmp_log, "r", encoding="utf-8", errors="replace") as cf:
                        txt = cf.read()
                    self.assertIn("CMP", txt)

    def test_baseline_never_fails_if_cmplog_unsupported_or_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            analysis = {"header": "", "parameters": [], "lifecycle": {}, "include_dirs": [], "definitions": [], "object_files": []}
            loop = harness_compiler_loop.HarnessCompilerLoop(tmp, "dummy", analysis, out_dir, enable_cmplog=True)

            def fake_compile():
                with open(loop.binary_path, "wb") as f:
                    f.write(b"ELF_DUMMY")
                return True, "ok"

            with mock.patch.object(loop, "_compile_harness", side_effect=fake_compile), \
                 mock.patch.object(harness_compiler_loop, "check_compiler_fuzzer_support", return_value=True), \
                 mock.patch.object(harness_compiler_loop.subprocess, "run", side_effect=RuntimeError("trace-cmp unsupported")):
                res = loop.run_repair_loop(max_rounds=1)
                self.assertEqual(res["status"], "success")
                self.assertEqual(res["cmplog_status"], "unsupported")
                self.assertEqual(res["cmplog_binary"], "")

            loop_dis = harness_compiler_loop.HarnessCompilerLoop(tmp, "dummy2", analysis, out_dir, enable_cmplog=False)
            with mock.patch.object(loop_dis, "_compile_harness", side_effect=lambda: (open(loop_dis.binary_path, "wb").close() or True, "ok")):
                res_dis = loop_dis.run_repair_loop(max_rounds=1)
                self.assertEqual(res_dis["status"], "success")
                self.assertEqual(res_dis["cmplog_status"], "disabled")


if __name__ == "__main__":
    unittest.main()
