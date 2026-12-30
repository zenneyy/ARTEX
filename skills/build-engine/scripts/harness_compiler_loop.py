#!/usr/bin/env python3
"""
harness_compiler_loop.py - Closed-Loop Compiler-Guided Fuzz Harness Synthesizer & Healer
Implements Team Atlanta ATLANTIS & Team 42 FuzzingBrain compiler repair loops.
Generates an LLVMFuzzerTestOneInput harness, compiles with Clang (-fsanitize=fuzzer,address,undefined),
and iteratively repairs compilation and linker errors until 100% clean compilation.
"""

import os
import sys
import re
import shutil
import hashlib
import json
import shlex
import argparse
import tempfile
import subprocess
from pathlib import Path

# Add scripts directory to path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from entrypoint_analyzer import EntrypointAnalyzer


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _truncate_text(text: str, default_limit: int) -> str:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    try:
        lim = int(raw) if raw else default_limit
    except ValueError:
        lim = default_limit
    if lim <= 0:
        return text
    return text[:lim]


def _file_defines_main(path: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    if path.endswith((".c", ".cpp", ".cc", ".cxx")):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as sf:
                return bool(re.search(r"\b(?:int|void)\s+main\s*\(", sf.read()))
        except Exception:
            return False
    if path.endswith((".o", ".obj", ".a")):
        nm = shutil.which("nm")
        if nm:
            try:
                res = subprocess.run(
                    [nm, "-g", "--defined-only", path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=_scaled_timeout(5.0),
                )
                if res.returncode == 0 and re.search(r"\bT\s+_?main\b", res.stdout):
                    return True
            except Exception:
                pass
    return False


def check_compiler_fuzzer_support(compiler: str) -> bool:
    """Checks whether compiler can compile AND link -fsanitize=fuzzer (Clang LibFuzzer)."""
    try:
        with tempfile.TemporaryDirectory(prefix="artex_fzchk_") as td:
            src = os.path.join(td, "probe.c")
            out = os.path.join(td, "probe.exe" if os.name == "nt" else "probe")
            with open(src, "w", encoding="utf-8") as f:
                f.write("#include <stddef.h>\n#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t s){ (void)d; (void)s; return 0; }\n")
            res = subprocess.run(
                [compiler, "-fsanitize=fuzzer", src, "-o", out],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_scaled_timeout(15.0),
            )
            return res.returncode == 0 and os.path.exists(out)
    except Exception:
        return False


def find_compiler(is_cpp: bool = False) -> str:
    """Discovers available Clang/GCC compiler binary across POSIX and Windows."""
    env_var = "CXX" if is_cpp else "CC"
    if os.environ.get(env_var):
        return os.environ[env_var]

    if os.name == "nt":
        cands = ["clang++.exe", "g++.exe", "clang++", "g++"] if is_cpp else ["clang.exe", "gcc.exe", "clang", "gcc"]
    else:
        cands = ["clang++", "g++", "/usr/bin/clang++", "/usr/bin/g++"] if is_cpp else ["clang", "gcc", "/usr/bin/clang", "/usr/bin/gcc"]
    for c in cands:
        resolved = shutil.which(c) or (c if os.path.isabs(c) and os.path.isfile(c) else None)
        if not resolved:
            continue
        try:
            res = subprocess.run([resolved, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=_scaled_timeout(5.0))
            if res.returncode == 0:
                return resolved
        except Exception:
            continue
    return "clang++" if is_cpp else "clang"

class HarnessCompilerLoop:
    """
    Closed-loop iterative compiler repair engine for fuzz harnesses.
    """

    def __init__(self, project_dir: str, func_name: str, analysis_data: dict, out_dir: str, is_cpp: bool = False, extra_sources: list = None, sanitizer: str = "", sancov: bool = False, harness_override: str = "", llm_repair_url: str = "", enable_cmplog: bool = True):
        self.project_dir = os.path.abspath(project_dir)
        self.func_name = func_name
        self.analysis = analysis_data
        self.out_dir = os.path.abspath(out_dir)
        os.makedirs(self.out_dir, exist_ok=True)
        self.is_cpp = is_cpp or self.analysis.get("is_cpp", False)
        self.extra_sources = [os.path.abspath(s) for s in (extra_sources or []) if os.path.exists(s)]
        self.sanitizer = (sanitizer or os.environ.get("ARTEX_SANITIZER_MODE") or "asan+ubsan").strip().lower()
        self.sancov = bool(sancov or os.environ.get("ARTEX_INSTRUMENT_SANCOV", "0") == "1")
        self.enable_cmplog = bool(enable_cmplog) and (os.environ.get("ARTEX_DISABLE_CMPLOG") or "").strip().lower() not in ("1", "true", "yes", "on")
        self.harness_override_code = ""
        if harness_override and os.path.isfile(harness_override):
            with open(harness_override, "r", encoding="utf-8", errors="replace") as hf:
                self.harness_override_code = hf.read()
        self.llm_repair_url = (llm_repair_url or os.environ.get("ARTEX_LLM_REPAIR_URL") or "").strip()
        self.include_dirs = list(self.analysis.get("include_dirs", []))
        self.object_files = list(self.analysis.get("object_files", []))
        self.definitions = list(self.analysis.get("definitions", []))
        self.headers_included = set()
        if self.analysis.get("header"):
            self.headers_included.add(self.analysis["header"])

        ext = ".cpp" if self.is_cpp else ".c"
        san_tag = self.sanitizer.replace("+", "_")
        suffix = f"_{san_tag}" if san_tag not in ("", "asan", "asan_ubsan") else ""
        exe_ext = ".exe" if os.name == "nt" else ""
        self.harness_path = os.path.join(self.out_dir, f"fuzz_{self.func_name}{ext}")
        self.binary_path = os.path.join(self.out_dir, f"fuzz_{self.func_name}{suffix}_bin{exe_ext}")
        self.cmplog_binary_path = os.path.join(self.out_dir, f"fuzz_{self.func_name}{suffix}_cmplog_bin{exe_ext}")

    def run_repair_loop(self, max_rounds: int | None = None) -> dict:
        if max_rounds is None:
            env_r = os.environ.get("ARTEX_HARNESS_COMPILE_ROUNDS")
            if env_r is not None and env_r.strip() != "":
                try:
                    max_rounds = max(0, int(env_r.strip()))
                except Exception:
                    max_rounds = 5
            else:
                max_rounds = 5
        else:
            max_rounds = max(0, int(max_rounds))

        unlimited = max_rounds == 0
        stall_cutoff = max(1, int(os.environ.get("ARTEX_STALL_CUTOFF") or 4))
        unlimited_cap = int(os.environ.get("ARTEX_HARNESS_UNLIMITED_CAP") or 128)

        repairs_applied = []
        last_compiler_output = ""
        rounds_used = 0
        prev_diag_hash = ""
        dup_diag_streak = 0

        round_idx = 0
        while True:
            round_idx += 1
            if not unlimited and round_idx > max_rounds:
                break
            if unlimited and unlimited_cap > 0 and round_idx > unlimited_cap:
                break
            rounds_used = round_idx
            # 1. Synthesize current harness source (or use LLM-repaired override code)
            harness_code = self.harness_override_code or self._generate_harness_source()
            with open(self.harness_path, "w", encoding="utf-8") as f:
                f.write(harness_code)

            # 2. Compile harness with Clang/GCC
            success, compiler_out = self._compile_harness()
            last_compiler_output = compiler_out

            if success:
                cmplog_bin, cmplog_status, cmplog_err = self._build_cmplog_companion_safe()
                out = {
                    "status": "success",
                    "func_name": self.func_name,
                    "harness_source": self.harness_path,
                    "harness_binary": self.binary_path,
                    "cmplog_binary": cmplog_bin,
                    "cmplog_status": cmplog_status,
                    "rounds_used": round_idx,
                    "unlimited": unlimited,
                    "repairs_applied": repairs_applied,
                    "compiler_output": compiler_out
                }
                if cmplog_err:
                    out["cmplog_output"] = cmplog_err
                return out

            if unlimited:
                sig = hashlib.sha256((compiler_out.strip() + "\x00" + harness_code.strip()).encode("utf-8", errors="replace")).hexdigest()
                if sig == prev_diag_hash:
                    dup_diag_streak += 1
                    if dup_diag_streak >= 1:
                        break
                else:
                    prev_diag_hash = sig
                    dup_diag_streak = 0

            # 3. Diagnose errors and apply deterministic repairs (clearing override if regenerated)
            self.harness_override_code = ""
            diagnosed_fixes = self._diagnose_and_repair(compiler_out)
            if not diagnosed_fixes and self.llm_repair_url:
                llm_code = self._invoke_llm_repair_callback(harness_code, compiler_out, round_idx)
                if llm_code and llm_code.strip() != harness_code.strip():
                    self.harness_override_code = llm_code
                    diagnosed_fixes = ["Applied Go->Python LLM repair callback patch"]
            if not diagnosed_fixes:
                # No automated repairs could be deduced from this error
                break

            for fix in diagnosed_fixes:
                repairs_applied.append(f"Round {round_idx}: {fix}")

        # Final check if binary exists
        is_built = os.path.exists(self.binary_path) and os.path.getsize(self.binary_path) > 0
        cmplog_bin, cmplog_status, _ = self._build_cmplog_companion_safe() if is_built else ("", "skipped", "")
        return {
            "status": "success" if is_built else "failed",
            "func_name": self.func_name,
            "harness_source": self.harness_path,
            "harness_binary": self.binary_path if is_built else "",
            "cmplog_binary": cmplog_bin,
            "cmplog_status": cmplog_status,
            "rounds_used": rounds_used,
            "unlimited": unlimited,
            "repairs_applied": repairs_applied,
            "compiler_output": last_compiler_output
        }

    def _invoke_llm_repair_callback(self, current_code: str, compiler_out: str, round_idx: int) -> str:
        """Invoke optional HTTP/local Go->Python LLM repair callback on non-trivial API/type errors."""
        if not self.llm_repair_url:
            return ""
        try:
            import urllib.request
            payload = json.dumps({
                "source_file": self.harness_path,
                "func_name": self.func_name,
                "original_code": current_code,
                "diagnostics": compiler_out[-4096:],
                "attempt": round_idx,
            }).encode("utf-8")
            req = urllib.request.Request(
                self.llm_repair_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=_scaled_timeout(30.0)) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
            repaired = str(body.get("repaired_code") or "").strip()
            if repaired and "LLVMFuzzerTestOneInput" in repaired:
                return repaired
        except Exception:
            pass
        return ""

    @staticmethod
    def _is_cpp_header(hdr_path: str) -> bool:
        if hdr_path.lower().endswith((".hpp", ".hxx", ".hh")):
            return True
        try:
            with open(hdr_path, "r", encoding="utf-8", errors="replace") as hf:
                txt = hf.read(16384)
            return bool(re.search(r"\b(?:namespace|class|template)\b", txt))
        except Exception:
            return False

    def _generate_harness_source(self) -> str:
        """Generates candidate C/C++ harness source with extern C header wrapping."""
        includes_lines = [
            "#include <stdint.h>",
            "#include <stddef.h>",
            "#include <stdlib.h>",
            "#include <string.h>",
        ]

        c_hdrs = []
        cpp_hdrs = []
        for h in sorted(list(self.headers_included)):
            norm_h = h.replace("\\", "/")
            inc_stmt = f'#include "{norm_h}"' if os.path.isabs(h) or "/" in norm_h else f'#include <{norm_h}>'
            if self.is_cpp and not self._is_cpp_header(h):
                c_hdrs.append(inc_stmt)
            else:
                cpp_hdrs.append(inc_stmt)

        includes_lines.extend(cpp_hdrs)
        if c_hdrs:
            includes_lines.append("#ifdef __cplusplus")
            includes_lines.append('extern "C" {')
            includes_lines.append("#endif")
            includes_lines.extend(c_hdrs)
            includes_lines.append("#ifdef __cplusplus")
            includes_lines.append("}")
            includes_lines.append("#endif")

        params = self.analysis.get("parameters", [])
        lifecycle = self.analysis.get("lifecycle", {})

        body_lines = []
        cleanup_lines = []
        call_args = []
        min_size = 1

        # Check for struct lifecycle setup
        if lifecycle.get("has_lifecycle") and lifecycle.get("init_call"):
            body_lines.append(f"    {lifecycle['struct_type']} *ctx = {lifecycle['init_call']};")
            body_lines.append("    if (!ctx) return 0;")
            if lifecycle.get("free_call"):
                cleanup_lines.append(f"    {lifecycle['free_call']};")

        # Two-pass parameter layout: allocate SCALAR_NUMERIC/SCALAR byte slices first so
        # BUFFER_DATA / BUFFER_SIZE / STRING_PARAM never overlap scalar bytes regardless of param order.
        scalar_offsets = {}
        scalar_steps = {}
        total_scalar_bytes = 0
        for idx, p in enumerate(params):
            role = p.get("role", "BUFFER_DATA")
            p_type = re.sub(r"\s+", " ", p.get("type", "const uint8_t *")).strip()
            if role in ("SCALAR_NUMERIC", "SCALAR"):
                p_low = p_type.lower()
                if "64" in p_low or "long" in p_low or "size_t" in p_low or "double" in p_low:
                    step = 8
                elif "16" in p_low or "short" in p_low:
                    step = 2
                elif "8" in p_low or "char" in p_low or "bool" in p_low:
                    step = 1
                else:
                    step = 4
                scalar_offsets[idx] = total_scalar_bytes
                scalar_steps[idx] = step
                total_scalar_bytes += step
                min_size = max(min_size, total_scalar_bytes)

        buf_offset = total_scalar_bytes
        for idx, p in enumerate(params):
            role = p.get("role", "BUFFER_DATA")
            p_name = p.get("name", f"arg_{idx}")
            p_type = re.sub(r"\s+", " ", p.get("type", "const uint8_t *")).strip()

            if role in ("STRUCT_POINTER", "CONTEXT_HANDLE"):
                if lifecycle.get("has_lifecycle"):
                    call_args.append(f"({p_type})ctx" if p_type and p_type != "void *" else "ctx")
                else:
                    body_lines.append(f"    {p_type} {p_name} = NULL;")
                    call_args.append(p_name)
            elif role == "BUFFER_DATA":
                cast = f"({p_type})" if p_type not in ("const uint8_t *", "const uint8_t*") else ""
                call_args.append(f"{cast}(Data + {buf_offset})")
            elif role == "BUFFER_SIZE":
                call_args.append(f"(Size >= {buf_offset} ? (Size - {buf_offset}) : 0)")
            elif role == "STRING_PARAM":
                body_lines.append(f"    size_t str_len_{idx} = Size >= {buf_offset} ? (Size - {buf_offset}) : 0;")
                body_lines.append(f"    char *str_{idx} = (char *)malloc(str_len_{idx} + 1);")
                body_lines.append(f"    if (!str_{idx}) return 0;")
                body_lines.append(f"    if (str_len_{idx} > 0) memcpy(str_{idx}, Data + {buf_offset}, str_len_{idx});")
                body_lines.append(f"    str_{idx}[str_len_{idx}] = '\\0';")
                call_args.append(f"str_{idx}")
                cleanup_lines.append(f"    free(str_{idx});")
            elif role in ("SCALAR_NUMERIC", "SCALAR"):
                sc_off = scalar_offsets[idx]
                sc_sz = scalar_steps[idx]
                decl_type = p_type[len("const "):].strip() if p_type.startswith("const ") else p_type
                body_lines.append(f"    {decl_type} val_{idx} = 0;")
                body_lines.append(f"    if (Size >= (size_t){sc_off} + sizeof({decl_type})) {{")
                body_lines.append(f"        memcpy(&val_{idx}, Data + {sc_off}, sizeof({decl_type}) <= {sc_sz} ? sizeof({decl_type}) : {sc_sz});")
                body_lines.append("    }")
                call_args.append(f"val_{idx}")
            else:
                call_args.append("0")

        # Invocations
        body_lines.append(f"    {self.func_name}({', '.join(call_args)});\n")
        body_lines.extend(cleanup_lines)

        wrapper_open = '#ifdef __cplusplus\nextern "C" {\n#endif\n' if self.is_cpp else ""
        wrapper_close = '\n#ifdef __cplusplus\n}\n#endif\n' if self.is_cpp else ""

        code = f"""{chr(10).join(includes_lines)}

{wrapper_open}
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {{
    if (Size < {min_size}) {{
        return 0;
    }}

{chr(10).join(body_lines)}
    return 0;
}}
{wrapper_close}

#if defined(ARTEX_STANDALONE_RUNNER) || defined(ARTEX_ENABLE_CMP_LOG)
#include <stdio.h>
#define ARTEX_PC_CAP 65536
static volatile uintptr_t _artex_sancov_pcs[ARTEX_PC_CAP];
static volatile size_t _artex_sancov_cnt = 0;
static FILE *_artex_cmp_fp = NULL;
#ifndef ARTEX_NO_SANCOV
#  if defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 8)
#    define ARTEX_NO_SANCOV __attribute__((no_sanitize_coverage))
#  else
#    define ARTEX_NO_SANCOV
#  endif
#endif
ARTEX_NO_SANCOV static void _artex_log_cmp(uint64_t a, uint64_t b, int bits) {{
    if (!_artex_cmp_fp) {{
        const char *p = getenv("ARTEX_CMP_LOG");
        if (p && *p) _artex_cmp_fp = fopen(p, "ab");
    }}
    if (_artex_cmp_fp && a != b) {{
        fprintf(_artex_cmp_fp, "[CMP%d] arg1=0x%llx arg2=0x%llx\\n", bits, (unsigned long long)a, (unsigned long long)b);
        fflush(_artex_cmp_fp);
    }}
}}
#ifdef __cplusplus
extern "C" {{
#endif
#if defined(ARTEX_STANDALONE_RUNNER)
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_pc(void) {{
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    size_t cnt = _artex_sancov_cnt;
    _artex_sancov_cnt = cnt + 1;
    for (size_t i = 0; i < cnt && i < ARTEX_PC_CAP; i++) {{
        if (_artex_sancov_pcs[i] == pc) return;
    }}
    if (cnt < ARTEX_PC_CAP) {{ _artex_sancov_pcs[cnt] = pc; }}
}}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {{
    static uint32_t g = 1;
    if (start == stop || *start) return;
    for (uint32_t *x = start; x < stop; x++) *x = g++;
}}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {{
    if (guard && !*guard) return;
    __sanitizer_cov_trace_pc();
}}
#endif
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) {{ _artex_log_cmp(a, b, 8); }}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) {{ _artex_log_cmp(a, b, 16); }}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) {{ _artex_log_cmp(a, b, 32); }}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) {{ _artex_log_cmp(a, b, 64); }}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) {{ _artex_log_cmp(a, b, 8); }}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) {{ _artex_log_cmp(a, b, 16); }}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) {{ _artex_log_cmp(a, b, 32); }}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) {{ _artex_log_cmp(a, b, 64); }}
ARTEX_NO_SANCOV __attribute__((weak)) void __sanitizer_cov_trace_switch(uint64_t val, void *cases) {{
    if (!cases) return;
    const uint64_t *cv = (const uint64_t *)cases;
    uint64_t n = cv[0];
    for (uint64_t i = 0; i < n && i < 32; i++) _artex_log_cmp(val, cv[2 + i], 64);
}}
#ifdef __cplusplus
}}
#endif
#if defined(ARTEX_STANDALONE_RUNNER)
ARTEX_NO_SANCOV static size_t _artex_unique_pcs(void) {{
    size_t n = 0;
    for (size_t i = 0; i < ARTEX_PC_CAP; i++) {{
        if (_artex_sancov_pcs[i] != 0) n++;
    }}
    return n;
}}
ARTEX_NO_SANCOV int main(int argc, char **argv) {{
    size_t executed = 0;
    long requested_runs = -1;
    int print_pcs = 0;
    for (int ai = 1; ai < argc; ai++) {{
        const char *arg = argv[ai];
        if (!arg) continue;
        if (strncmp(arg, "-runs=", 6) == 0) {{
            requested_runs = strtol(arg + 6, NULL, 10);
            continue;
        }}
        if (strcmp(arg, "-print_pcs=1") == 0) {{
            print_pcs = 1;
            continue;
        }}
        if (arg[0] == '-') continue;
        FILE *fp = fopen(arg, "rb");
        if (fp) {{
            uint8_t *buf = (uint8_t *)malloc(1048576);
            if (buf) {{
                size_t n = fread(buf, 1, 1048576, fp);
                LLVMFuzzerTestOneInput(buf, n);
                executed++;
                free(buf);
            }}
            fclose(fp);
        }}
    }}
    if (executed == 0) {{
        long target_runs = requested_runs > 0 ? requested_runs : 1;
        static const uint8_t probe0[] = {{ 'S', 'A', 'M', 'P', 'L', 'E', 0, 1 }};
        static const uint8_t probe1[64] = {{ 'A', 'R', 'T', 'E', 'X', 0x7f, 0xff, 0x0a }};
        static const uint8_t probe2[] = {{ 0x00, 0x01, 0x02, 0x03 }};
        for (long r = 0; r < target_runs; r++) {{
            if (r % 3 == 0) LLVMFuzzerTestOneInput(probe0, sizeof(probe0));
            else if (r % 3 == 1) LLVMFuzzerTestOneInput(probe1, sizeof(probe1));
            else LLVMFuzzerTestOneInput(probe2, sizeof(probe2));
            executed++;
        }}
    }}
    if (_artex_cmp_fp) fclose(_artex_cmp_fp);
    if (print_pcs) {{
        for (size_t i = 0; i < ARTEX_PC_CAP; i++) {{
            if (_artex_sancov_pcs[i] != 0) {{
                fprintf(stderr, "NEW_PC: 0x%lx\\n", (unsigned long)_artex_sancov_pcs[i]);
            }}
        }}
    }}
    size_t uniq_cov = _artex_unique_pcs();
    size_t feat_cnt = _artex_sancov_cnt > uniq_cov ? _artex_sancov_cnt : uniq_cov;
    fprintf(stderr, "cov: %zu ft: %zu Done %zu runs in 0 second(s)\\n", uniq_cov, feat_cnt, executed);
    printf("cov: %zu ft: %zu Done %zu runs in 0 second(s)\\n", uniq_cov, feat_cnt, executed);
    return 0;
}}
#endif
#endif
"""
        return code

    def _sanitizer_flags(self, compiler: str, has_fuzzer: bool) -> list:
        mode = self.sanitizer or "asan+ubsan"
        is_clang = "clang" in os.path.basename(compiler).lower()
        base_map = {
            "asan": (["-fsanitize=fuzzer,address"] if has_fuzzer else ["-fsanitize=address"]),
            "asan+ubsan": (["-fsanitize=fuzzer,address,undefined"] if has_fuzzer else ["-fsanitize=address,undefined"]),
            "msan": (["-fsanitize=fuzzer,memory", "-fsanitize-memory-track-origins=2"] if has_fuzzer else ["-fsanitize=memory", "-fsanitize-memory-track-origins=2"]),
            "ubsan": (["-fsanitize=fuzzer,undefined", "-fno-sanitize-recover=all"] if has_fuzzer else ["-fsanitize=undefined", "-fno-sanitize-recover=all"]),
            "tsan": (["-fsanitize=fuzzer,thread"] if has_fuzzer else ["-fsanitize=thread"]),
        }
        flags = list(base_map.get(mode, base_map["asan+ubsan"]))
        if not has_fuzzer:
            flags.append("-DARTEX_STANDALONE_RUNNER=1")
            flags.append("-DARTEX_ENABLE_CMP_LOG=1")
            flags.append("-fsanitize-coverage=trace-pc-guard,trace-cmp" if is_clang else "-fsanitize-coverage=trace-pc,trace-cmp")
        return flags

    def _append_target_flags(self, cmd: list) -> None:
        for inc in self.include_dirs:
            cmd.extend(["-I", inc])
        for d in self.definitions:
            cmd.append(d)
        for obj in self.object_files:
            if not _file_defines_main(obj):
                cmd.append(obj)
        for src in self.extra_sources:
            if not _file_defines_main(src):
                cmd.append(src)

    def _compile_harness(self) -> tuple:
        """Executes Clang compilation command with selected sanitizer matrix & Sancov pass."""
        compiler = find_compiler(self.is_cpp)
        has_fuzzer = check_compiler_fuzzer_support(compiler)

        cmd = [
            compiler,
            "-g",
            "-O1",
            "-fno-omit-frame-pointer",
        ]
        cmd.extend(self._sanitizer_flags(compiler, has_fuzzer))

        cmd.extend([
            self.harness_path,
            "-o",
            self.binary_path
        ])
        self._append_target_flags(cmd)

        try:
            res = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(120.0),
            )
            success = (res.returncode == 0) and os.path.exists(self.binary_path)
            output = res.stderr if res.stderr else res.stdout
            return success, output
        except Exception as e:
            return False, str(e)

    def _build_cmplog_companion_safe(self) -> tuple[str, str, str]:
        """
        Builds a companion CMPLog / trace-cmp binary alongside -fsanitize=fuzzer so
        ARTEX_CMP_LOG (cmp_trace.log) populates live during LibFuzzer campaigns.
        Never fails the baseline build if unsupported or disabled.
        """
        if not self.enable_cmplog:
            return "", "disabled", ""

        compiler = find_compiler(self.is_cpp)
        has_fuzzer = check_compiler_fuzzer_support(compiler)
        if not has_fuzzer:
            # Baseline binary already uses ARTEX_STANDALONE_RUNNER + ARTEX_ENABLE_CMP_LOG + trace-cmp
            return (self.binary_path if os.path.exists(self.binary_path) else ""), "integrated", ""

        is_clang = "clang" in os.path.basename(compiler).lower()
        trace_cmp_flag = "-fsanitize-coverage=trace-pc-guard,trace-cmp" if is_clang else "-fsanitize-coverage=trace-pc,trace-cmp"

        attempts = [
            # Attempt 1: sanitizer + trace-cmp standalone runner
            ["-g", "-O1", "-fno-omit-frame-pointer"] + self._sanitizer_flags(compiler, has_fuzzer=False),
            # Attempt 2: trace-cmp-only fallback (no sanitizer runtime overhead/conflicts)
            ["-g", "-O1", "-fno-omit-frame-pointer", "-DARTEX_STANDALONE_RUNNER=1", "-DARTEX_ENABLE_CMP_LOG=1", trace_cmp_flag],
            # Attempt 3: minimal trace-cmp only
            ["-g", "-O1", "-fno-omit-frame-pointer", "-DARTEX_STANDALONE_RUNNER=1", "-DARTEX_ENABLE_CMP_LOG=1", "-fsanitize-coverage=trace-cmp"],
        ]

        last_err = ""
        for flags in attempts:
            cmd = [compiler] + flags + [self.harness_path, "-o", self.cmplog_binary_path]
            self._append_target_flags(cmd)
            try:
                res = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=_scaled_timeout(90.0),
                )
                if res.returncode == 0 and os.path.exists(self.cmplog_binary_path) and os.path.getsize(self.cmplog_binary_path) > 0:
                    return self.cmplog_binary_path, "success", ""
                last_err = res.stderr or res.stdout or f"exit={res.returncode}"
            except Exception as e:
                last_err = str(e)

        return "", "unsupported", _truncate_text(last_err, 1024)

    def _diagnose_and_repair(self, compiler_out: str) -> list:
        """Analyzes Clang/GCC compiler diagnostics and updates compilation state."""
        fixes = []
        q_open = r"['\u2018`]"
        q_close = r"['\u2019']"

        # 1. Missing Header / Unknown Type
        type_pats = (
            rf"error:\s*unknown type name\s+{q_open}(?P<type>[^{q_close[1:-1]}]+){q_close}",
            rf"error:\s*{q_open}(?P<type>[^{q_close[1:-1]}]+){q_close}\s+does not name a type",
        )
        for tpat in type_pats:
            for m in re.finditer(tpat, compiler_out):
                missing_type = m.group("type").strip()
                hdr = self._find_header_for_symbol(missing_type)
                if hdr and hdr not in self.headers_included:
                    self.headers_included.add(hdr)
                    fixes.append(f"Added missing header '{hdr}' for type '{missing_type}'")

        # 2. Undeclared Identifier / Function (Clang + GCC)
        id_pats = (
            rf"error:\s*(?:use of undeclared identifier|call to undeclared function)\s+{q_open}(?P<id>[^{q_close[1:-1]}]+){q_close}",
            rf"error:\s*{q_open}(?P<id>[^{q_close[1:-1]}]+){q_close}\s+was not declared in this scope",
            rf"(?:error|warning):\s*implicit declaration of function\s+{q_open}(?P<id>[^{q_close[1:-1]}]+){q_close}",
        )
        for ipat in id_pats:
            for m in re.finditer(ipat, compiler_out):
                ident = m.group("id").strip()
                hdr = self._find_header_for_symbol(ident)
                if hdr and hdr not in self.headers_included:
                    self.headers_included.add(hdr)
                    fixes.append(f"Added missing header '{hdr}' for identifier '{ident}'")

        # 3. Undefined Reference (Clang/GCC/MSVC linker diagnostics)
        for m in re.finditer(rf"undefined (?:reference to\s+{q_open}|symbol:\s*)(?P<sym>[^'\u2019\n]+)", compiler_out):
            sym = m.group("sym").strip()
            src_or_obj = self._find_source_or_object_for_symbol(sym)
            if src_or_obj:
                if src_or_obj.endswith((".o", ".a", ".obj")) and src_or_obj not in self.object_files:
                    self.object_files.append(src_or_obj)
                    fixes.append(f"Linked object file '{os.path.basename(src_or_obj)}' to resolve '{sym}'")
                elif src_or_obj.endswith((".c", ".cpp", ".cc", ".cxx")) and src_or_obj not in self.extra_sources:
                    self.extra_sources.append(src_or_obj)
                    fixes.append(f"Linked source file '{os.path.basename(src_or_obj)}' to resolve '{sym}'")

        # 4. C++ Linkage mismatch: undefined reference in C mode without extern "C"
        if not self.is_cpp and "undefined reference" in compiler_out:
            self.is_cpp = True
            fixes.append("Switched harness compilation unit to C++ mode")

        return fixes

    def _find_header_for_symbol(self, symbol: str) -> str:
        """Searches project headers for definition of a symbol."""
        for root, dirnames, files in os.walk(self.project_dir):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__") and not d.startswith(".artex_")]
            for f in files:
                if f.endswith((".h", ".hpp", ".hxx")):
                    f_path = os.path.join(root, f)
                    try:
                        with open(f_path, "r", encoding="utf-8", errors="replace") as hf:
                            if re.search(r'\b' + re.escape(symbol) + r'\b', hf.read()):
                                return f_path
                    except Exception:
                        continue
        return ""

    def _find_source_or_object_for_symbol(self, symbol: str) -> str:
        """Searches project directory for source or object defining symbol (excluding main() units)."""
        clean_sym = symbol.split('(')[0].strip()
        for root, dirnames, files in os.walk(self.project_dir):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__") and not d.startswith(".artex_")]
            for f in files:
                if f.endswith((".o", ".a")):
                    f_path = os.path.join(root, f)
                    if _file_defines_main(f_path):
                        continue
                    try:
                        nm = shutil.which("nm")
                        if nm:
                            res = subprocess.run(
                                [nm, "-g", "--defined-only", "-C", f_path],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=_scaled_timeout(3.0),
                            )
                            if res.returncode == 0 and re.search(r'\b' + re.escape(clean_sym) + r'(?:\(|$|\s)', res.stdout):
                                return f_path
                    except Exception:
                        pass
                    continue
                elif f.endswith((".c", ".cpp", ".cc", ".cxx")):
                    f_path = os.path.join(root, f)
                    if _file_defines_main(f_path):
                        continue
                    try:
                        with open(f_path, "r", encoding="utf-8", errors="replace") as sf:
                            if re.search(r'\b' + re.escape(clean_sym) + r'\s*\(', sf.read()):
                                return f_path
                    except Exception:
                        continue
        return ""

def main():
    parser = argparse.ArgumentParser(description="Closed-Loop Compiler-Guided Fuzz Harness Synthesizer & Healer")
    parser.add_argument("--project-dir", required=True, help="Target project directory")
    parser.add_argument("--func-name", required=True, help="Target function name")
    parser.add_argument("--header", help="Path to header file")
    parser.add_argument("--compile-commands", help="Path to compile_commands.json")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Output directory")
    parser.add_argument("--max-rounds", type=int, default=None, help="Maximum repair rounds (0 = unlimited, default: ARTEX_HARNESS_COMPILE_ROUNDS or 5)")
    parser.add_argument("--is-cpp", action="store_true", help="Compile as C++")
    parser.add_argument("--extra-sources", nargs="*", default=[], help="Extra source or object files")
    parser.add_argument("--sanitizer", default="", help="Sanitizer mode: asan|msan|ubsan|tsan|asan+ubsan")
    parser.add_argument("--sancov", action="store_true", help="Enable trace-pc-guard,trace-cmp instrumentation")
    parser.add_argument("--harness-override", default="", help="Optional path to pre-repaired harness source (e.g. from Go LLM repair hook)")
    parser.add_argument("--llm-repair-url", default="", help="Optional HTTP endpoint for Go->Python LLM repair callback")
    parser.add_argument("--no-cmplog", action="store_true", help="Disable companion CMPLog binary build")
    parser.add_argument("--out-json", help="Path to write output JSON")

    args = parser.parse_args()

    # Step 1: Analyze entrypoint
    analyzer = EntrypointAnalyzer(
        project_dir=args.project_dir,
        func_name=args.func_name,
        header=args.header,
        comp_db_path=args.compile_commands
    )
    analysis_res = analyzer.analyze()

    # Step 2: Run closed-loop compiler repair
    loop = HarnessCompilerLoop(
        project_dir=args.project_dir,
        func_name=args.func_name,
        analysis_data=analysis_res,
        out_dir=args.out_dir,
        is_cpp=args.is_cpp,
        extra_sources=args.extra_sources,
        sanitizer=args.sanitizer,
        sancov=args.sancov,
        harness_override=args.harness_override,
        llm_repair_url=args.llm_repair_url,
        enable_cmplog=not args.no_cmplog,
    )
    result = loop.run_repair_loop(max_rounds=args.max_rounds)

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
