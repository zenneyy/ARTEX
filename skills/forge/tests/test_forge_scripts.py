#!/usr/bin/env python3
"""
Unit & integration tests for all 7 upgraded scripts in skills/forge/scripts/.
"""

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

FORGE_SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if FORGE_SCRIPTS not in sys.path:
    sys.path.insert(0, FORGE_SCRIPTS)

import binary_dissector
import concolic_engine
import exploit_synth
import heap_modeler
import pov_builder
import rop_forge
import smt_solver


class ForgeScriptsTests(unittest.TestCase):
    def test_pov_builder_type_safe_check_and_strict_local_crash(self):
        with tempfile.TemporaryDirectory() as td:
            # 1) HTTP check with str literal must not crash on bytes response
            pov_str = pov_builder.build_pov_script(
                td, "AUTH_BYPASS", "https://example.test/login",
                success_check="'admin' in response",
            )
            with open(pov_str, "r", encoding="utf-8") as f:
                txt = f.read()
            self.assertIn("_eval_check", txt)

            # 2) Local binary returning exit code 1 cleanly without signal/sanitizer must NOT pass
            if os.name == "nt":
                benign_py = os.path.join(td, "benign.py")
                with open(benign_py, "w", encoding="utf-8") as bf:
                    bf.write("import sys\nprint('usage error')\nsys.exit(1)\n")
                pov_local = pov_builder.build_pov_script(
                    td, "MEMORY_CORRUPTION", sys.executable,
                    payload="AAAA", success_check="returncode != 0", extra_args=benign_py,
                )
            else:
                benign_script = os.path.join(td, "benign.sh")
                with open(benign_script, "w", encoding="utf-8") as bf:
                    bf.write("#!/bin/sh\necho 'usage error'\nexit 1\n")
                os.chmod(benign_script, 0o755)
                pov_local = pov_builder.build_pov_script(
                    td, "MEMORY_CORRUPTION", benign_script,
                    payload="AAAA", success_check="returncode != 0",
                )
            res_benign = subprocess.run([sys.executable, pov_local], capture_output=True, text=True)
            self.assertEqual(res_benign.returncode, 1)

            # 3) Local binary crashing via SIGSEGV (exit 139) or ASan marker MUST pass
            if os.name == "nt":
                crash_py = os.path.join(td, "crash.py")
                with open(crash_py, "w", encoding="utf-8") as cf:
                    cf.write("import sys\nsys.stderr.write('ERROR: AddressSanitizer: heap-buffer-overflow\\n')\nsys.exit(1)\n")
                pov_crash = pov_builder.build_pov_script(
                    td, "MEMORY_CORRUPTION", sys.executable,
                    payload="AAAA", success_check="returncode != 0", extra_args=crash_py,
                )
            else:
                crash_script = os.path.join(td, "crash.sh")
                with open(crash_script, "w", encoding="utf-8") as cf:
                    cf.write("#!/bin/sh\necho 'ERROR: AddressSanitizer: heap-buffer-overflow' >&2\nexit 1\n")
                os.chmod(crash_script, 0o755)
                pov_crash = pov_builder.build_pov_script(
                    td, "MEMORY_CORRUPTION", crash_script,
                    payload="AAAA", success_check="returncode != 0",
                )
            res_crash = subprocess.run([sys.executable, pov_crash], capture_output=True, text=True)
            self.assertEqual(res_crash.returncode, 0)

            # 4) CLI outputs target and vuln_class keys and rejects invalid --headers-json
            cli_ok = subprocess.run(
                [sys.executable, os.path.join(FORGE_SCRIPTS, "pov_builder.py"),
                 "--out-dir", td, "--vuln-class", "XSS", "--target", "https://example.test"],
                capture_output=True, text=True, check=True,
            )
            doc = json.loads(cli_ok.stdout)
            self.assertEqual(doc["target"], "https://example.test")
            self.assertEqual(doc["vuln_class"], "XSS")

            cli_bad_hdr = subprocess.run(
                [sys.executable, os.path.join(FORGE_SCRIPTS, "pov_builder.py"),
                 "--out-dir", td, "--vuln-class", "XSS", "--target", "https://example.test",
                 "--headers-json", "{invalid"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(cli_bad_hdr.returncode, 0)
            self.assertEqual(json.loads(cli_bad_hdr.stdout)["status"], "error")

    def test_heap_modeler_chunk_math_glibc_versions_and_lazy_z3(self):
        # Non-SMT simulation must not include int_overflow_32_sample unless requested
        sim = heap_modeler.simulate_contiguous_heap([24, 32], glibc_version="2.39")
        self.assertNotIn("int_overflow_32_sample", sim)
        self.assertEqual(sim["chunks"][0]["chunk_size"], 32)
        # 24B request fits in 32B chunk because next chunk's prev_size (8B) is usable
        self.assertEqual(sim["chunks"][0]["usable_capacity"], 24)
        disp = heap_modeler.calculate_displacement(sim, 0, 1)
        # From user_data (base+16) to dst.mchunk_size (base+32+8) = 24 bytes; prev_size = 16 bytes
        self.assertEqual(disp["bytes_to_target_prev_size"], 16)
        self.assertEqual(disp["bytes_to_target_header"], 24)
        self.assertEqual(disp["bytes_to_target_payload"], 32)
        # glibc 2.39 removes hooks & enables safe-linking + random tcache key
        model = sim["allocator_model"]
        self.assertTrue(model["safe_linking"]["enabled"])
        self.assertFalse(model["malloc_hooks"]["__free_hook_present"])
        self.assertEqual(model["tcache"]["double_free_key_mode"], "random_uintptr")

        model_227 = heap_modeler.build_glibc_allocator_model("2.27")
        self.assertFalse(model_227["safe_linking"]["enabled"])
        self.assertTrue(model_227["malloc_hooks"]["__free_hook_present"])
        self.assertEqual(model_227["tcache"]["double_free_key_mode"], "none")

        # Empty --allocations returns clean JSON error
        cli_empty = subprocess.run(
            [sys.executable, os.path.join(FORGE_SCRIPTS, "heap_modeler.py"), "--allocations"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(cli_empty.returncode, 0)
        self.assertEqual(json.loads(cli_empty.stdout)["status"], "error")

    def test_rop_forge_multiarch_arm32_mips_and_chains(self):
        # Minimal synthetic ARM32 little-endian ELF header + executable section
        with tempfile.TemporaryDirectory() as td:
            arm_bin = os.path.join(td, "arm32_test.elf")
            code = b"\x01\x80\xbd\xe8" + b"\x00\x00\x00\xef" + b"\x1e\xff\x2f\xe1"
            # Construct minimal ELF32 LE with e_machine=0x28 (ARM32) and 1 section header
            e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
            ehdr = struct.pack("<16sHHIIIIIHHHHHH", e_ident, 2, 0x28, 1, 0x1000, 0, 52 + len(code), 0, 52, 0, 0, 40, 1, 0)
            shdr = struct.pack("<IIIIIIIIII", 0, 1, 0x6, 0x1000, 52, len(code), 0, 0, 4, 0)
            with open(arm_bin, "wb") as f:
                f.write(ehdr + code + shdr)
            cli = subprocess.run(
                [sys.executable, os.path.join(FORGE_SCRIPTS, "rop_forge.py"), "--binary", arm_bin],
                capture_output=True, text=True, check=True,
            )
            doc = json.loads(cli.stdout)
            self.assertEqual(doc["arch"], "arm32")
            self.assertGreaterEqual(doc["gadget_count"], 2)
            self.assertIn("ALIGNMENT_RET", {g["capability"] for g in doc["gadgets"]})

            # Missing binary returns structured JSON error cleanly
            cli_miss = subprocess.run(
                [sys.executable, os.path.join(FORGE_SCRIPTS, "rop_forge.py"), "--binary", os.path.join(td, "missing")],
                capture_output=True, text=True,
            )
            self.assertNotEqual(cli_miss.returncode, 0)
            self.assertEqual(json.loads(cli_miss.stdout)["status"], "error")

    def test_binary_dissector_elf_entry_and_x86_alignment(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "sample.c")
            bin_p = os.path.join(td, "sample")
            with open(src, "w", encoding="utf-8") as f:
                f.write("#include <stdio.h>\nint main(int argc, char **argv){ puts(\"hi\"); return argc; }\n")
            subprocess.run(["gcc", "-O0", src, "-o", bin_p], check=True)
            meta = binary_dissector.inspect_binary_metadata(bin_p)
            self.assertIn("entry_point", meta)
            entry_int = int(meta["entry_point"], 16)
            self.assertGreater(entry_int, 0)
            self.assertTrue(any("puts" in imp for imp in meta["imports"]))
            insns = binary_dissector.disassemble_with_capstone(bin_p, entry_int, window=6, raise_missing=True)
            self.assertTrue(any(i["is_target"] for i in insns))

    def test_exploit_synth_and_smt_solver_validation(self):
        with tempfile.TemporaryDirectory() as td:
            bin_p = os.path.join(td, "dummy.bin")
            with open(bin_p, "wb") as f:
                f.write(b"\x7fELF\x02\x01\x01" + b"\x00" * 57)
            # Odd bad-chars-hex returns structured JSON error instead of ValueError traceback
            bad_cli = subprocess.run(
                [sys.executable, os.path.join(FORGE_SCRIPTS, "exploit_synth.py"),
                 "--binary", bin_p, "--bad-chars-hex", "0"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(bad_cli.returncode, 0)
            self.assertEqual(json.loads(bad_cli.stdout)["status"], "error")

            # Excluding 0x41 ('A') picks non-0x41 padding byte
            res = exploit_synth.synthesize_pov_verification_layout(
                binary_path=bin_p, cyclic_offset=16, bad_chars=b"\x00\x41", out_dir=td,
            )
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["pov_length"], 24)

        # smt_solver handles malformed stdin JSON cleanly and supports large --length without DoS
        bad_json = subprocess.run(
            [sys.executable, os.path.join(FORGE_SCRIPTS, "smt_solver.py")],
            input="{not_json", capture_output=True, text=True,
        )
        self.assertNotEqual(bad_json.returncode, 0)
        self.assertEqual(json.loads(bad_json.stdout)["status"], "error")

        large_bc = smt_solver.solve_bad_characters(4096, ["0x00", "0x0a", "0x41"])
        self.assertTrue(large_bc["satisfiable"])
        self.assertEqual(large_bc["length"], 4096)

    def test_concolic_engine_cfg_cache_and_target_sinks_pie(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "target.c")
            bin_p = os.path.join(td, "target_pie")
            with open(src, "w", encoding="utf-8") as f:
                f.write(
                    "#include <stdio.h>\n"
                    "#include <unistd.h>\n"
                    "__attribute__((noinline)) void win_sink(void) { puts(\"WIN\"); }\n"
                    "int main(void) {\n"
                    "  char buf[8] = {0};\n"
                    "  if (read(0, buf, 4) != 4) return 1;\n"
                    "  if (buf[0] == 'Z' && buf[1] == '9' && buf[2] == 'K' && buf[3] == '!') win_sink();\n"
                    "  return 0;\n"
                    "}\n"
                )
            subprocess.run(["gcc", "-O0", "-fPIE", "-pie", src, "-o", bin_p], check=True)
            nm_out = subprocess.run(["nm", "-n", bin_p], capture_output=True, text=True, check=True).stdout
            win_rva = None
            for line in nm_out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[2] == "win_sink":
                    win_rva = int(parts[0], 16)
                    break
            self.assertIsNotNone(win_rva)

            sinks_json = os.path.join(td, "target_sinks.json")
            with open(sinks_json, "w", encoding="utf-8") as sf:
                json.dump({
                    "status": "success",
                    "binary": bin_p,
                    "sink_rvas": [hex(win_rva)],
                    "frontier_blocks": [hex(win_rva)],
                    "target_sinks": [{
                        "candidate_id": "TAINT-MEMO-001",
                        "vuln_class": "MEMORY_CORRUPTION",
                        "sink_function": "win_sink",
                        "exploitability_score": 90,
                        "rva": win_rva,
                        "rva_hex": hex(win_rva),
                        "symbol_offset": "win_sink+0x0",
                    }],
                }, sf)

            out_dir = os.path.join(td, "corpus_out")
            out_file = os.path.join(td, "payload.bin")
            res_ts = concolic_engine.solve_target_sinks(
                bin_p, sinks_json, [], input_size=8, timeout=30,
                out_file=out_file, out_dir=out_dir,
            )
            self.assertEqual(res_ts["status"], "success")
            self.assertTrue(bytes.fromhex(res_ts["payload_hex"]).startswith(b"Z9K!"))
            self.assertTrue(len(res_ts["corpus_candidates"]) >= 1)

            # Verify CFG cache miss then hit in Driller frontier mode
            cdir = os.path.join(td, "seeds")
            os.makedirs(cdir)
            with open(os.path.join(cdir, "seed0"), "wb") as f:
                f.write(b"AAAA")
            os.environ["ARTEX_CFG_CACHE_DIR"] = os.path.join(td, "cfg_cache")
            concolic_engine._CFG_MEM_CACHE.clear()
            r1 = concolic_engine.solve_driller_frontier(
                bin_p, cdir, os.path.join(td, "d1"), input_size=8, timeout=15, target_sinks_path=sinks_json
            )
            self.assertFalse(r1["cfg_cache_hit"])
            r2 = concolic_engine.solve_driller_frontier(
                bin_p, cdir, os.path.join(td, "d2"), input_size=8, timeout=15, target_sinks_path=sinks_json
            )
            self.assertTrue(r2["cfg_cache_hit"])


if __name__ == "__main__":
    unittest.main()
