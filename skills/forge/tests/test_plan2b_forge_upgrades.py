#!/usr/bin/env python3
"""
Plan 2B unit & integration tests for:
- skills/forge/scripts/concolic_engine.py (SimProcedures + CFG-distance search)
- skills/forge/scripts/exploit_synth.py (multi-gadget ROP chains)
- skills/forge/scripts/pov_builder.py (UDP SOCK_DGRAM, channels, hashed filenames, strict custom checks)
- skills/debugger/scripts/headless_debugger.py (--input-mode stdin|file|argv)
"""

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

FORGE_SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
DEBUGGER_SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "debugger", "scripts"))
for _p in (FORGE_SCRIPTS, DEBUGGER_SCRIPTS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import concolic_engine
import exploit_synth
import headless_debugger
import pov_builder


def _build_synthetic_elf64(
    exec_code: bytes,
    text_vaddr: int = 0x401000,
    bss_vaddr: int = 0x404000,
    bss_size: int = 0x100,
    rodata_bytes: bytes = b"/bin/sh\x00",
    rodata_vaddr: int = 0x402000,
) -> bytes:
    """Construct a valid minimal ELF64 LE binary with .text, .rodata, .bss, and section string table."""
    shstrtab = b"\x00.text\x00.rodata\x00.bss\x00.shstrtab\x00"
    off_text_name = 1
    off_rodata_name = 7
    off_bss_name = 15
    off_shstr_name = 20

    ehdr_size = 64
    text_off = ehdr_size
    rodata_off = text_off + len(exec_code)
    shstr_off = rodata_off + len(rodata_bytes)
    # Align section headers to 8 bytes
    pad_len = (8 - (shstr_off + len(shstrtab)) % 8) % 8
    shoff = shstr_off + len(shstrtab) + pad_len

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    # ET_EXEC=2, EM_X86_64=0x3E
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 0x3E, 1, text_vaddr, 0, shoff, 0, ehdr_size, 0, 0, 64, 5, 4,
    )
    # Null section, .text (PROGBITS, ALLOC|EXECINSTR=6), .rodata (PROGBITS, ALLOC=2), .bss (NOBITS=8, WRITE|ALLOC=3), .shstrtab (STRTAB=3)
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack("<IIQQQQIIQQ", off_text_name, 1, 0x6, text_vaddr, text_off, len(exec_code), 0, 0, 16, 0)
    sh_rodata = struct.pack("<IIQQQQIIQQ", off_rodata_name, 1, 0x2, rodata_vaddr, rodata_off, len(rodata_bytes), 0, 0, 8, 0)
    sh_bss = struct.pack("<IIQQQQIIQQ", off_bss_name, 8, 0x3, bss_vaddr, shstr_off, bss_size, 0, 0, 8, 0)
    sh_shstr = struct.pack("<IIQQQQIIQQ", off_shstr_name, 3, 0x0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)

    return ehdr + exec_code + rodata_bytes + shstrtab + (b"\x00" * pad_len) + sh_null + sh_text + sh_rodata + sh_bss + sh_shstr


class Plan2BForgeUpgradesTests(unittest.TestCase):
    def test_cfg_distance_and_state_prioritization(self):
        cfg_edges = {
            0x1000: [0x1020, 0x1040],
            0x1020: [0x1060],
            0x1040: [0x1080],
            0x1060: [0x10A0],
            0x10A0: [0x10F0],
        }
        block_ranges = [(0x1000, 0x10), (0x1020, 0x10), (0x1060, 0x10), (0x10A0, 0x10), (0x10F0, 0x20)]
        # Target is mid-block inside 0x10F0
        dists = concolic_engine.compute_cfg_distance_map(cfg_edges, [0x10F8], block_ranges=block_ranges)
        self.assertEqual(dists[0x10F0], 0)
        self.assertEqual(dists[0x10A0], 1)
        self.assertEqual(dists[0x1060], 2)
        self.assertEqual(dists[0x1020], 3)
        self.assertEqual(dists[0x1000], 4)
        self.assertNotIn(0x1080, dists)

        class _Hist:
            def __init__(self, addrs):
                self.bbl_addrs = addrs

        class _DummyState:
            def __init__(self, addr, hist):
                self.addr = addr
                self.history = _Hist(hist)

        st_far = _DummyState(0x1080, [0x1000, 0x1040, 0x1080, 0x1080])
        st_close = _DummyState(0x10A0, [0x1000, 0x1020, 0x1060, 0x10A0])
        st_mid = _DummyState(0x1060, [0x1000, 0x1020, 0x1060])
        active, deferred = concolic_engine.prioritize_states(
            [st_far, st_mid, st_close],
            cfg_distances=dists,
            target_addrs={0x10F8},
            observed_blocks={0x1000, 0x1040},
            max_active=2,
            block_ranges=block_ranges,
        )
        self.assertEqual([s.addr for s in active], [0x10A0, 0x1060])
        self.assertEqual([s.addr for s in deferred], [0x1080])

    def test_concolic_degrades_cleanly_without_angr(self):
        sentinel = object()
        orig = sys.modules.get("angr", sentinel)
        sys.modules["angr"] = None
        try:
            r1 = concolic_engine.solve_concolic_path("/nonexistent/bin", 0x401000, [], 16, 5)
            self.assertEqual(r1["error_class"], "sandbox_missing_dep")
            r2 = concolic_engine.solve_target_sinks("/nonexistent/bin", "{}", [], 16, 5)
            self.assertEqual(r2["error_class"], "sandbox_missing_dep")
        finally:
            if orig is sentinel:
                sys.modules.pop("angr", None)
            else:
                sys.modules["angr"] = orig

    def test_concolic_simprocs_sscanf_strtoul_strstr_memchr_fgets_read_and_std_string(self):
        try:
            import angr  # noqa: F401
        except ImportError:
            self.skipTest("angr not installed in this Python environment")

        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")

        with tempfile.TemporaryDirectory() as td:
            c_src = os.path.join(td, "simproc_c.c")
            c_bin = os.path.join(td, "simproc_c")
            with open(c_src, "w", encoding="utf-8") as f:
                f.write(
                    "#include <stdio.h>\n"
                    "#include <stdlib.h>\n"
                    "#include <string.h>\n"
                    "#include <unistd.h>\n"
                    "__attribute__((noinline)) void win_c(void) { puts(\"C_WIN\"); }\n"
                    "int main(void) {\n"
                    "  char buf[24] = {0};\n"
                    "  if (!fgets(buf, sizeof(buf), stdin)) return 1;\n"
                    "  if (!memchr(buf, ':', 4)) return 2;\n"
                    "  if (!strstr(buf, \"K:\")) return 3;\n"
                    "  unsigned int code = 0;\n"
                    "  if (sscanf(buf, \"K:%2u:\", &code) != 1) return 4;\n"
                    "  unsigned long val = strtoul(buf + 5, NULL, 10);\n"
                    "  if (code == 42 && val == 99) win_c();\n"
                    "  return 0;\n"
                    "}\n"
                )
            subprocess.run(["gcc", "-O0", "-no-pie", c_src, "-o", c_bin], check=True)
            nm_out = subprocess.run(["nm", "-n", c_bin], capture_output=True, text=True, check=True).stdout
            win_addr = None
            for line in nm_out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[2] == "win_c":
                    win_addr = int(parts[0], 16)
                    break
            self.assertIsNotNone(win_addr)

            sinks_json = os.path.join(td, "sinks.json")
            with open(sinks_json, "w", encoding="utf-8") as sf:
                json.dump({
                    "target_sinks": [{
                        "candidate_id": "C-SIMPROC-1",
                        "vuln_class": "CODE_EXECUTION",
                        "sink_function": "win_c",
                        "exploitability_score": 95,
                        "address": hex(win_addr),
                    }],
                }, sf)

            cov_json = os.path.join(td, "cov.json")
            with open(cov_json, "w", encoding="utf-8") as cf:
                json.dump({"covered_pcs": [], "frontier_blocks": [hex(win_addr)]}, cf)

            res = concolic_engine.solve_target_sinks(
                c_bin, sinks_json, [], input_size=16, timeout=30, coverage_bitmap_path=cov_json,
            )
            self.assertEqual(res["status"], "success", msg=str(res))
            self.assertTrue(res.get("cfg_guided"))
            payload = bytes.fromhex(res["payload_hex"])
            proc = subprocess.run([c_bin], input=payload, capture_output=True)
            self.assertIn(b"C_WIN", proc.stdout, msg=f"payload={payload!r} stdout={proc.stdout!r}")

            # Verify C++ std::string binary solves cleanly with SimProcedures
            if shutil.which("g++"):
                cpp_src = os.path.join(td, "simproc_cpp.cpp")
                cpp_bin = os.path.join(td, "simproc_cpp")
                with open(cpp_src, "w", encoding="utf-8") as f:
                    f.write(
                        "#include <string>\n"
                        "#include <unistd.h>\n"
                        "#include <cstdio>\n"
                        "extern \"C\" __attribute__((noinline)) void win_cpp(void) { puts(\"CPP_WIN\"); }\n"
                        "int main(void) {\n"
                        "  char raw[16] = {0};\n"
                        "  if (read(0, raw, 8) <= 0) return 1;\n"
                        "  raw[8] = '\\0';\n"
                        "  std::string s(raw);\n"
                        "  if (s.size() >= 6 && s.find(\"AB9\") != std::string::npos && s.compare(0, 3, \"ZZZ\") == 0) {\n"
                        "    win_cpp();\n"
                        "  }\n"
                        "  return 0;\n"
                        "}\n"
                    )
                subprocess.run(["g++", "-O0", "-no-pie", cpp_src, "-o", cpp_bin], check=True)
                nm_cpp = subprocess.run(["nm", "-n", cpp_bin], capture_output=True, text=True, check=True).stdout
                win_cpp = None
                for line in nm_cpp.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and parts[2] == "win_cpp":
                        win_cpp = int(parts[0], 16)
                        break
                self.assertIsNotNone(win_cpp)
                res_cpp = concolic_engine.solve_concolic_path(
                    cpp_bin, win_cpp, [], input_size=12, timeout=30,
                )
                self.assertEqual(res_cpp["status"], "success", msg=str(res_cpp))
                self.assertIn("read", res_cpp.get("simprocs_installed", []))
                cpp_payload = bytes.fromhex(res_cpp["payload_hex"])
                cpp_proc = subprocess.run([cpp_bin], input=cpp_payload, capture_output=True)
                self.assertIn(b"CPP_WIN", cpp_proc.stdout, msg=f"payload={cpp_payload!r}")

    def test_exploit_synth_multi_gadget_rop_and_stack_pivot(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. Full write-what-where + syscall ROP chain
            # pop rdi; ret | pop rsi; ret | pop rdx; ret | pop rax; ret | mov [rdi], rsi; ret | syscall; ret | ret
            code_www = (
                b"\x5f\xc3" +
                b"\x5e\xc3" +
                b"\x5a\xc3" +
                b"\x58\xc3" +
                b"\x48\x89\x37\xc3" +
                b"\x0f\x05\xc3" +
                b"\xc3"
            )
            elf_www = os.path.join(td, "rop_www.elf")
            with open(elf_www, "wb") as f:
                f.write(_build_synthetic_elf64(
                    code_www,
                    text_vaddr=0x1111111111401111,
                    rodata_vaddr=0x1111111111402111,
                    bss_vaddr=0x1111111111404111,
                ))

            res = exploit_synth.synthesize_pov_verification_layout(
                binary_path=elf_www,
                cyclic_offset=40,
                bad_chars=b"\x00\x0a\x0d",
                out_dir=td,
            )
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["chain_strategy"], "write_what_where_syscall")
            self.assertGreater(res["rop_chain_length"], 16)
            caps_in_chain = {s.get("capability") for s in res["rop_chain"] if s.get("capability")}
            self.assertTrue({"ARG1_CONTROL", "ARG2_CONTROL", "WRITE_WHAT_WHERE", "RAX_CONTROL", "SYSCALL"}.issubset(caps_in_chain))
            self.assertTrue(os.path.isfile(res["pov_script"]))
            # Verify no bad chars in packed chain
            chain_bytes = bytes.fromhex("".join(s["bytes_hex"] for s in res["rop_chain"]))
            for bad_b in (0x00, 0x0A, 0x0D):
                self.assertNotIn(bad_b, chain_bytes)

            # 2. Stack pivot strategy with canonical x64 addresses avoiding \x0a\x0d
            code_piv = b"\x5c\xc3\xc3"  # pop rsp; ret | ret
            elf_piv = os.path.join(td, "rop_piv.elf")
            with open(elf_piv, "wb") as f:
                f.write(_build_synthetic_elf64(code_piv, text_vaddr=0x401111, bss_vaddr=0x404111))
            res_piv = exploit_synth.synthesize_pov_verification_layout(
                binary_path=elf_piv, cyclic_offset=32, bad_chars=b"\x0a\x0d", out_dir=td,
            )
            self.assertEqual(res_piv["status"], "success")
            self.assertEqual(res_piv["chain_strategy"], "stack_pivot")
            self.assertIn("STACK_PIVOT", {s.get("capability") for s in res_piv["rop_chain"]})

            # 3. ret2csu gadget detection & assembly
            csu_pop = b"\x5b\x5d\x41\x5c\x41\x5d\x41\x5e\x41\x5f\xc3"
            csu_call = b"\x4c\x89\xf2\x4c\x89\xf6\x44\x89\xe7\x41\xff\x14\xdf"
            csu_info = exploit_synth._scan_ret2csu_gadgets(
                elf_piv, _build_synthetic_elf64(csu_pop + b"\x90" + csu_call, text_vaddr=0x401111),
                b"\x0a\x0d", 8, "little",
            )
            self.assertIn("pop_gadget", csu_info)
            self.assertIn("call_gadget", csu_info)

    def test_pov_builder_udp_dgram_channels_collision_free_and_custom_oracle(self):
        # 1. Real UDP (SOCK_DGRAM) loopback PoV verification
        udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_srv.bind(("127.0.0.1", 0))
        udp_port = udp_srv.getsockname()[1]
        stop_flag = threading.Event()

        def _udp_worker():
            udp_srv.settimeout(0.2)
            while not stop_flag.is_set():
                try:
                    data, addr = udp_srv.recvfrom(1024)
                    if b"PING_UDP" in data:
                        udp_srv.sendto(b"PONG_EXPLOIT_OK", addr)
                    else:
                        udp_srv.sendto(b"NOPE", addr)
                except socket.timeout:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=_udp_worker, daemon=True)
        t.start()
        env_run = dict(os.environ)
        env_run["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
        try:
            with tempfile.TemporaryDirectory() as td:
                pov_udp_ok = pov_builder.build_pov_script(
                    td, "PROTOCOL_CRASH", "127.0.0.1", port=udp_port,
                    payload="PING_UDP", success_check="b'PONG_EXPLOIT_OK' in response", protocol="udp",
                )
                pov_udp_fail = pov_builder.build_pov_script(
                    td, "PROTOCOL_CRASH", "127.0.0.1", port=udp_port,
                    payload="OTHER", success_check="b'PONG_EXPLOIT_OK' in response", protocol="udp",
                )
                # Collision-free filenames for same vuln_class
                self.assertNotEqual(pov_udp_ok, pov_udp_fail)
                self.assertIn("exploit_pov_protocol_crash_", os.path.basename(pov_udp_ok))
                self.assertTrue(os.path.isfile(pov_udp_ok))
                self.assertTrue(os.path.isfile(pov_udp_fail))

                r_ok = subprocess.run([sys.executable, pov_udp_ok], env=env_run, capture_output=True, text=True)
                self.assertEqual(r_ok.returncode, 0, msg=r_ok.stdout + r_ok.stderr)
                r_fail = subprocess.run([sys.executable, pov_udp_fail], env=env_run, capture_output=True, text=True)
                self.assertEqual(r_fail.returncode, 1, msg=r_fail.stdout + r_fail.stderr)
        finally:
            stop_flag.set()
            udp_srv.close()
            t.join(timeout=2.0)

        # 2. Local channels: argv, file, env, jni + explicit custom check on MEMORY_CORRUPTION/CRASH
        with tempfile.TemporaryDirectory() as td:
            driver = os.path.join(td, "chan_driver.py")
            with open(driver, "w", encoding="utf-8") as df:
                df.write(
                    "import os, sys\n"
                    "mode = sys.argv[1]\n"
                    "if mode == 'argv':\n"
                    "    print('ARGV:' + sys.argv[2])\n"
                    "elif mode == 'file':\n"
                    "    with open(sys.argv[2], 'r', encoding='utf-8') as f: print('FILE:' + f.read())\n"
                    "elif mode == 'env':\n"
                    "    print('ENV:' + os.environ.get('MY_FUZZ_VAR', ''))\n"
                )
            os.chmod(driver, 0o755)

            py_bin = sys.executable
            pov_argv = pov_builder.build_pov_script(
                td, "MEMORY_CORRUPTION", py_bin, payload="ARG_TOKEN",
                success_check="'ARGV:ARG_TOKEN' in response", channel="argv", extra_args=f"{driver} argv @@",
            )
            self.assertEqual(subprocess.run([sys.executable, pov_argv], capture_output=True).returncode, 0)

            pov_file = pov_builder.build_pov_script(
                td, "MEMORY_CORRUPTION", py_bin, payload="FILE_TOKEN",
                success_check="'FILE:FILE_TOKEN' in response", channel="file", extra_args=f"{driver} file @@",
            )
            self.assertEqual(subprocess.run([sys.executable, pov_file], capture_output=True).returncode, 0)

            pov_env = pov_builder.build_pov_script(
                td, "CRASH", py_bin, payload="ENV_TOKEN",
                success_check="'ENV:ENV_TOKEN' in response", channel="env", extra_args=f"{driver} env", env_var="MY_FUZZ_VAR",
            )
            self.assertEqual(subprocess.run([sys.executable, pov_env], capture_output=True).returncode, 0)

            # Custom oracle must NOT blindly pass on a crash without matching assertion
            if os.name == "nt":
                crash_no_marker_py = os.path.join(td, "crash_no_marker.py")
                with open(crash_no_marker_py, "w", encoding="utf-8") as cf:
                    cf.write("import sys\nsys.stderr.write('ERROR: AddressSanitizer: heap-buffer-overflow\\n')\nsys.exit(139)\n")
                pov_strict_custom = pov_builder.build_pov_script(
                    td, "MEMORY_CORRUPTION", py_bin, payload="A",
                    success_check="'MAGIC_TOKEN' in response", extra_args=crash_no_marker_py,
                )
            else:
                crash_no_marker = os.path.join(td, "crash_no_marker.sh")
                with open(crash_no_marker, "w", encoding="utf-8") as cf:
                    cf.write("#!/bin/sh\necho 'ERROR: AddressSanitizer: heap-buffer-overflow' >&2\nexit 139\n")
                os.chmod(crash_no_marker, 0o755)
                pov_strict_custom = pov_builder.build_pov_script(
                    td, "MEMORY_CORRUPTION", crash_no_marker, payload="A",
                    success_check="'MAGIC_TOKEN' in response",
                )
            self.assertEqual(subprocess.run([sys.executable, pov_strict_custom], capture_output=True).returncode, 1)

            # JNI shared library channel
            if shutil.which("gcc"):
                jni_c = os.path.join(td, "jni_lib.c")
                jni_so = os.path.join(td, "libjnitest.so")
                with open(jni_c, "w", encoding="utf-8") as jf:
                    jf.write(
                        "#include <stdio.h>\n"
                        "#include <string.h>\n"
                        "int Java_com_artex_Native_check(void *env, void *obj, const char *data, size_t len) {\n"
                        "  if (len >= 5 && memcmp(data, \"JNI99\", 5) == 0) { printf(\"JNI_HIT\\n\"); fflush(stdout); return 0; }\n"
                        "  return 1;\n"
                        "}\n"
                    )
                subprocess.run(["gcc", "-shared", "-fPIC", jni_c, "-o", jni_so], check=True)
                pov_jni = pov_builder.build_pov_script(
                    td, "CODE_EXECUTION", jni_so, payload="JNI99",
                    success_check="'JNI_HIT' in response", channel="jni", func_name="Java_com_artex_Native_check",
                )
                r_jni = subprocess.run([sys.executable, pov_jni], capture_output=True, text=True)
                self.assertEqual(r_jni.returncode, 0, msg=r_jni.stdout + r_jni.stderr)

    def test_headless_debugger_input_modes_stdin_file_argv(self):
        with tempfile.TemporaryDirectory() as td:
            pfile = os.path.join(td, "payload.bin")
            with open(pfile, "wb") as pf:
                pf.write(b"AAA\x00BBB")

            gdb_file, toks_file, stdin_file = headless_debugger._build_debugger_target_args("-v @@", pfile, "file", use_wsl=False)
            self.assertEqual(stdin_file, "")
            self.assertIn(pfile, toks_file[1])
            self.assertNotIn("@@", gdb_file)

            gdb_argv, toks_argv, stdin_argv = headless_debugger._build_debugger_target_args("", pfile, "argv", use_wsl=False)
            self.assertEqual(stdin_argv, "")
            self.assertEqual(toks_argv, ["AAABBB"])
            self.assertIn("AAABBB", gdb_argv)

            with self.assertRaises(ValueError):
                headless_debugger._build_debugger_target_args("", pfile, "invalid_mode", use_wsl=False)

            if shutil.which("gcc") and shutil.which("gdb"):
                # Live GDB triage using --input-mode file and --input-mode argv
                src = os.path.join(td, "dbg_modes.c")
                bin_p = os.path.join(td, "dbg_modes")
                with open(src, "w", encoding="utf-8") as cf:
                    cf.write(
                        "#include <stdio.h>\n"
                        "#include <string.h>\n"
                        "int main(int argc, char **argv) {\n"
                        "  if (argc < 3) return 0;\n"
                        "  if (strcmp(argv[1], \"--file\") == 0) {\n"
                        "    FILE *f = fopen(argv[2], \"rb\");\n"
                        "    if (!f) return 1;\n"
                        "    char b[16]; fread(b, 1, 16, f); fclose(f);\n"
                        "    if (b[0] == 'X') { volatile int *p = (int*)0x41414141; *p = 1; }\n"
                        "  } else if (strcmp(argv[1], \"--argv\") == 0) {\n"
                        "    if (argv[2][0] == 'Y') { volatile int *p = (int*)0; *p = 1; }\n"
                        "  }\n"
                        "  return 0;\n"
                        "}\n"
                    )
                subprocess.run(["gcc", "-O0", src, "-o", bin_p], check=True)

                file_pay = os.path.join(td, "in_file.bin")
                with open(file_pay, "wb") as f:
                    f.write(b"XCRASH")
                res_file = subprocess.run(
                    [sys.executable, os.path.join(DEBUGGER_SCRIPTS, "headless_debugger.py"),
                     "--binary", bin_p, "--payload", file_pay, "--args", "--file @@", "--input-mode", "file"],
                    capture_output=True, text=True, check=True,
                )
                doc_file = json.loads(res_file.stdout)
                self.assertEqual(doc_file["input_mode"], "file")
                self.assertTrue(doc_file["triage"]["crashed"], msg=str(doc_file))

                argv_pay = os.path.join(td, "in_argv.bin")
                with open(argv_pay, "wb") as f:
                    f.write(b"YCRASH")
                res_argv = subprocess.run(
                    [sys.executable, os.path.join(DEBUGGER_SCRIPTS, "headless_debugger.py"),
                     "--binary", bin_p, "--payload", argv_pay, "--args=--argv", "--input-mode", "argv"],
                    capture_output=True, text=True, check=True,
                )
                doc_argv = json.loads(res_argv.stdout)
                self.assertEqual(doc_argv["input_mode"], "argv")
                self.assertTrue(doc_argv["triage"]["crashed"], msg=str(doc_argv))


if __name__ == "__main__":
    unittest.main()
