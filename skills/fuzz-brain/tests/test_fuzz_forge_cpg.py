#!/usr/bin/env python3
"""
Regression test suite for Phases M5 & M7 upgraded Python engines:
- build-engine sanitizer matrix & auto_harness_synth ctx substitution
- fuzz-brain coverage_bitmap_engine (.sancov/real PC) & dictionary_extractor
- forge binary_dissector, rop_forge (exec section virtual addrs), heap_modeler (Z3), pov_builder HTTP/TLS
- debugger headless_debugger (LLDB + De Bruijn cyclic offset)
- cpg-taint tree_sitter_engine + scoped cpg_analyzer
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "skills", "build-engine", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "skills", "fuzz-brain", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "skills", "forge", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "skills", "debugger", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "skills", "cpg-taint", "scripts"))

import auto_harness_synth
import coverage_bitmap_engine
import corpus_distiller
import cmp_directed_mutator
import crash_dedup_engine
import dictionary_extractor
import differential_fuzzer
import java_vuln_sanitizers
import jazzer_harness_synth
import trace_normalizer
import binary_dissector
import rop_forge
import heap_modeler
import pov_builder
import headless_debugger
import tree_sitter_engine
import cpg_analyzer


class FuzzForgeCPGTests(unittest.TestCase):
    def test_auto_harness_substitutes_ctx(self):
        src = auto_harness_synth.synthesize_harness_code(
            {
                "name": "parse_packet",
                "parameters": [
                    {"name": "ctx", "type": "FuzzedContext *", "role": "CONTEXT_HANDLE"},
                    {"name": "data", "type": "const uint8_t *", "role": "BUFFER_DATA"},
                    {"name": "size", "type": "size_t", "role": "BUFFER_SIZE"},
                ],
            },
            "parser.h",
            lifecycle_info={"init_func": "init_ctx", "cleanup_func": "free_ctx"},
        )
        self.assertIn("void *ctx = init_ctx();", src)
        self.assertIn("parse_packet((FuzzedContext *)ctx,", src)
        self.assertIn("free_ctx(ctx);", src)
        self.assertIn("LLVMFuzzerTestOneInput", src)

    def test_coverage_bitmap_extracts_real_pcs_from_sancov(self):
        with tempfile.TemporaryDirectory() as td:
            cdir = os.path.join(td, "corpus")
            os.makedirs(cdir)
            sancov_file = os.path.join(cdir, "target.1234.sancov")
            # 64-bit little-endian sancov magic (0xC0BFFFFFFFFFFF64) + 3 PCs
            with open(sancov_file, "wb") as f:
                f.write((0xC0BFFFFFFFFFFF64).to_bytes(8, "little"))
                for addr in (0x401100, 0x401200, 0x401300):
                    f.write(addr.to_bytes(8, "little"))
            bm = coverage_bitmap_engine.CoverageBitmap()
            pcs = coverage_bitmap_engine.CoverageExtractor("")._parse_sancov_files(cdir, bm)
            self.assertEqual(pcs, 3)

            # Simulate real libFuzzer: bare seed file prints no cov:/NEW_PC:, corpus dir prints #1 INITED cov: 3 ft: 4
            if os.name == "nt":
                fake_lf_py = os.path.join(td, "fake_lf.py")
                with open(fake_lf_py, "w", encoding="utf-8") as f:
                    f.write(
                        "import os, sys\n"
                        "if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):\n"
                        "    sys.stderr.write('#1\\tINITED cov: 3 ft: 4 corp: 1/12b exec/s: 0 rss: 25Mb\\n')\n"
                        "    sys.stderr.write('COVERED_FUNC: hits: 1 edges: 2/3 cov_target\\n')\n"
                        "else:\n"
                        "    sys.stderr.write('Running 1 inputs 1 time(s) each.\\n')\n"
                    )
                fake_lf = os.path.join(td, "fake_lf.bat")
                with open(fake_lf, "w", encoding="utf-8") as f:
                    f.write(f'@"{sys.executable}" "{fake_lf_py}" %*\n')
            else:
                fake_lf = os.path.join(td, "fake_lf.sh")
                with open(fake_lf, "w", encoding="utf-8") as f:
                    f.write("#!/bin/sh\n")
                    f.write('if [ -d "$1" ]; then\n')
                    f.write('  echo "#1\tINITED cov: 3 ft: 4 corp: 1/12b exec/s: 0 rss: 25Mb" >&2\n')
                    f.write('  echo "COVERED_FUNC: hits: 1 edges: 2/3 cov_target" >&2\n')
                    f.write("else\n")
                    f.write('  echo "Running 1 inputs 1 time(s) each." >&2\n')
                    f.write('  echo "Executed $1 in 0 ms" >&2\n')
                    f.write("fi\n")
                os.chmod(fake_lf, 0o755)
            seed_f = os.path.join(td, "seed.bin")
            with open(seed_f, "wb") as f:
                f.write(b"SAM_TEST")
            bm_lf = coverage_bitmap_engine.CoverageExtractor(fake_lf).evaluate_seed(seed_f)
            self.assertGreater(bm_lf.count_unique_edges(), 0)
            self.assertFalse(bm_lf.synthetic)

    def test_dictionary_extractor_parses_c_and_elf_rodata(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "sample.c")
            bin_p = os.path.join(td, "sample")
            with open(src, "w", encoding="utf-8") as f:
                f.write('#include <stdio.h>\nint main(){ const char *u="https://example.test/api"; const char *k="ARTEX_MAGIC_TOKEN"; return (k[0]==\'A\'&&u[0]==\'h\')?0:1; }\n')
            if shutil.which("gcc"):
                subprocess.run(["gcc", "-O0", src, "-o", bin_p], check=True)
                bin_toks = dictionary_extractor.extract_tokens_from_binary(bin_p)
                self.assertTrue(len(bin_toks) > 0)
            out_dict = os.path.join(td, "tokens.dict")
            res = dictionary_extractor.extract_project_dictionary(td, out_dict)
            self.assertEqual(res["status"], "success")
            with open(out_dict, "r", encoding="utf-8") as df:
                dict_txt = df.read()
            self.assertIn("ARTEX_MAGIC_TOKEN", dict_txt)
            self.assertIn("https://example.test/api", dict_txt)
            byte_strs = dictionary_extractor.hex_to_byte_strings("504b0304")
            self.assertIn('"\\x50\\x4b\\x03\\x04"', byte_strs)

    def test_binary_dissector_and_rop_forge_virtual_addresses(self):
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed on host")
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "bin.c")
            bin_p = os.path.join(td, "bin")
            with open(src, "w", encoding="utf-8") as f:
                f.write("#include <stdio.h>\nint main(){ return 0; }\n")
            subprocess.run(["gcc", "-no-pie", "-O0", src, "-o", bin_p], check=True)
            meta = binary_dissector.inspect_binary_metadata(bin_p)
            self.assertEqual(meta.get("arch"), "x86_64")
            self.assertTrue(len(meta.get("exec_sections", [])) > 0)
            gadgets = rop_forge.scan_rop_gadgets(bin_p, per_category_limit=20)
            self.assertTrue(len(gadgets) > 0)
            self.assertTrue(str(gadgets[0]["vaddr"]).startswith("0x"))

    def test_heap_modeler_z3_and_headless_debugger_lldb_cyclic(self):
        ov = heap_modeler.solve_integer_overflow(16, 16, bit_width=32)
        self.assertIsInstance(ov, dict)
        pat = b"Aa0Aa1Aa"
        # Little-endian 64-bit hex for first 8 cyclic bytes ("Aa0Aa1Aa")
        val = int.from_bytes(pat, "little")
        lldb_out = (
            "Process 77 stopped\n"
            "* thread #1, stop reason = signal SIGSEGV: address not mapped\n"
            "General Purpose Registers:\n"
            f"       rip = {hex(val)}\n"
        )
        triage = headless_debugger.parse_gdb_output(lldb_out)
        self.assertTrue(triage["crashed"])
        self.assertEqual(triage["signal"], "SIGSEGV")
        self.assertIn("CODE_EXECUTION", triage["primitive_class"])

    def test_pov_builder_http_generation(self):
        with tempfile.TemporaryDirectory() as td:
            p = pov_builder.build_pov_script(
                td, "AUTH_BYPASS", "https://example.test/admin", port=0,
                payload="", success_check="'admin' in response",
                method="POST", headers={"Cookie": "session=forged"}, insecure_tls=True,
            )
            with open(p, "r", encoding="utf-8") as f:
                code = f.read()
            self.assertIn("test_http_target", code)
            self.assertIn("ARTEX_VERIFY_URL", code)

    def test_cpg_scoped_def_use_overwrite_clears_taint(self):
        with tempfile.TemporaryDirectory() as td:
            py_f = os.path.join(td, "clean_overwrite.py")
            with open(py_f, "w", encoding="utf-8") as f:
                f.write(
                    "import os\n"
                    "def safe_handler(request):\n"
                    "    cmd = request.args.get('cmd')\n"
                    "    cmd = 'echo safe'\n"
                    "    os.system(cmd)\n"
                )
            findings = cpg_analyzer.analyze_file(py_f, "python")
            self.assertEqual(findings, [])
            ast_res = tree_sitter_engine.parse_project_ast(td, "python")
            self.assertGreaterEqual(ast_res["functions_extracted"], 1)

            # Negative control: clean bounded C helper must not trigger false-positive findings
            clean_c = os.path.join(td, "safe.c")
            with open(clean_c, "w", encoding="utf-8") as cf:
                cf.write(
                    "#include <stdio.h>\n"
                    "int format_fixed(char *out, size_t cap) {\n"
                    "    if (!out || cap < 8) return -1;\n"
                    "    return snprintf(out, cap, \"%s\", \"const_safe\");\n"
                    "}\n"
                )
            self.assertEqual(cpg_analyzer.analyze_file(clean_c, "c"), [])

    def test_corpus_distiller_empty_coverage_fallback_and_same_dir_safe(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "s1.bin"), "wb") as f:
                f.write(b"UNIQUE_A")
            with open(os.path.join(td, "s2.bin"), "wb") as f:
                f.write(b"UNIQUE_A")
            with open(os.path.join(td, "s3.bin"), "wb") as f:
                f.write(b"UNIQUE_B")
            res = corpus_distiller.CorpusDistiller(td, td, binary_path=None).distill()
            self.assertEqual(res["status"], "success")
            self.assertTrue(res["coverage_unavailable_fallback"])
            self.assertEqual(res["distilled_seed_count"], 2)

    def test_trace_normalizer_windows_paths_and_dedup_clusters(self):
        trace = (
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014\n"
            "    #0 0x7ff61234 in Ns::Cls::parse(int, char*) C:\\src\\parser.cpp:42:10\n"
        )
        norm = trace_normalizer.normalize_trace(trace)
        self.assertEqual(norm["primary_stack"][0]["file"], "C:/src/parser.cpp")
        self.assertEqual(norm["primary_stack"][0]["line"], 42)
        self.assertEqual(norm["primary_stack"][0]["function"], "Ns::Cls::parse(int, char*)")

        dedup = crash_dedup_engine.cluster_crashes([
            {"seed_path": "/tmp/crash-1", "trace_text": "custom panic alpha"},
            {"seed_path": "/tmp/crash-2", "trace_text": "custom panic beta"},
        ])
        self.assertEqual(dedup["unique_bugs"], 2)

    def test_jazzer_scalar_order_and_hooks_filter_jar_urls(self):
        with tempfile.TemporaryDirectory() as td:
            synth = jazzer_harness_synth.JazzerHarnessSynthesizer(
                "com.example.Decoder", "decode", ["byte[]", "int", "boolean"], is_static=True
            )
            res = synth.synthesize(td)
            code = res["source_code"]
            self.assertLess(code.index("data.consumeInt()"), code.index("data.consumeRemainingAsBytes()"))
            self.assertLess(code.index("data.consumeBoolean()"), code.index("data.consumeRemainingAsBytes()"))
            raw_res = jazzer_harness_synth.JazzerHarnessSynthesizer(
                "com.example.Decoder", "decodeStr", ["String"], is_static=True, use_provider=False
            ).synthesize(td)
            self.assertIn("StandardCharsets.UTF_8", raw_res["source_code"])
            hres = java_vuln_sanitizers.JavaVulnSanitizers().generate_hooks(td)
            self.assertEqual(hres["package_name"], "fuzz.sanitizers")
            with open(hres["hooks_file"], "r", encoding="utf-8") as hf:
                hooks_src = hf.read()
            self.assertIn("jar:file:", hooks_src)

    def test_cmp_mutator_hex_and_differential_fuzzer_ssrf_guard(self):
        with tempfile.TemporaryDirectory() as td:
            seed = os.path.join(td, "seed.bin")
            with open(seed, "wb") as f:
                f.write(b"\x00" * 16)
            mut = cmp_directed_mutator.CMPDirectedMutator(seed, td)
            muts = mut.mutate_from_comparisons([{"type": "CMP32", "val": "0x504B0304", "size": 4}])
            self.assertTrue(any(m["target_bytes_hex"] == "04034b50" for m in muts))
            with self.assertRaises(ValueError):
                differential_fuzzer.run_differential_fuzz(
                    "", "", [b"x"], max_inputs=1, out_dir=td,
                    mode="http",
                    unpatched_url="http://169.254.169.254/latest/meta-data/",
                    patched_url="http://169.254.169.254/latest/meta-data/",
                )


if __name__ == "__main__":
    unittest.main()
