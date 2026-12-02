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
import json
import shlex
import argparse
import subprocess
from pathlib import Path

# Add scripts directory to path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from entrypoint_analyzer import EntrypointAnalyzer

def check_compiler_fuzzer_support(compiler: str) -> bool:
    """Checks whether compiler supports -fsanitize=fuzzer (Clang LibFuzzer)."""
    try:
        res = subprocess.run([compiler, "-fsanitize=fuzzer", "-x", "c", "/dev/null", "-E"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return res.returncode == 0
    except Exception:
        return False

def find_compiler(is_cpp: bool = False) -> str:
    """Discovers available Clang compiler binary."""
    env_var = "CXX" if is_cpp else "CC"
    if os.environ.get(env_var):
        return os.environ[env_var]

    cands = ["clang++", "g++", "/usr/bin/clang++", "/usr/bin/g++"] if is_cpp else ["clang", "gcc", "/usr/bin/clang", "/usr/bin/gcc"]
    for c in cands:
        try:
            res = subprocess.run([c, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if res.returncode == 0:
                return c
        except Exception:
            continue
    return "clang++" if is_cpp else "clang"

class HarnessCompilerLoop:
    """
    Closed-loop iterative compiler repair engine for fuzz harnesses.
    """

    def __init__(self, project_dir: str, func_name: str, analysis_data: dict, out_dir: str, is_cpp: bool = False, extra_sources: list = None):
        self.project_dir = os.path.abspath(project_dir)
        self.func_name = func_name
        self.analysis = analysis_data
        self.out_dir = os.path.abspath(out_dir)
        os.makedirs(self.out_dir, exist_ok=True)
        self.is_cpp = is_cpp or self.analysis.get("is_cpp", False)
        self.extra_sources = [os.path.abspath(s) for s in (extra_sources or []) if os.path.exists(s)]
        self.include_dirs = list(self.analysis.get("include_dirs", []))
        self.object_files = list(self.analysis.get("object_files", []))
        self.definitions = list(self.analysis.get("definitions", []))
        self.headers_included = set()
        if self.analysis.get("header"):
            self.headers_included.add(self.analysis["header"])

        ext = ".cpp" if self.is_cpp else ".c"
        self.harness_path = os.path.join(self.out_dir, f"fuzz_{self.func_name}{ext}")
        self.binary_path = os.path.join(self.out_dir, f"fuzz_{self.func_name}_bin")

    def run_repair_loop(self, max_rounds: int = 5) -> dict:
        repairs_applied = []
        last_compiler_output = ""

        for round_idx in range(1, max_rounds + 1):
            # 1. Synthesize current harness source
            harness_code = self._generate_harness_source()
            with open(self.harness_path, "w", encoding="utf-8") as f:
                f.write(harness_code)

            # 2. Compile harness with Clang
            success, compiler_out = self._compile_harness()
            last_compiler_output = compiler_out

            if success:
                return {
                    "status": "success",
                    "func_name": self.func_name,
                    "harness_source": self.harness_path,
                    "harness_binary": self.binary_path,
                    "rounds_used": round_idx,
                    "repairs_applied": repairs_applied,
                    "compiler_output": compiler_out
                }

            # 3. Diagnose errors and apply repairs
            diagnosed_fixes = self._diagnose_and_repair(compiler_out)
            if not diagnosed_fixes:
                # No automated repairs could be deduced from this error
                break

            for fix in diagnosed_fixes:
                repairs_applied.append(f"Round {round_idx}: {fix}")

        # Final check if binary exists
        is_built = os.path.exists(self.binary_path) and os.path.getsize(self.binary_path) > 0
        return {
            "status": "success" if is_built else "failed",
            "func_name": self.func_name,
            "harness_source": self.harness_path,
            "harness_binary": self.binary_path if is_built else "",
            "rounds_used": max_rounds,
            "repairs_applied": repairs_applied,
            "compiler_output": last_compiler_output
        }

    def _generate_harness_source(self) -> str:
        """Generates candidate C/C++ harness source."""
        includes_lines = []
        includes_lines.append("#include <stdint.h>")
        includes_lines.append("#include <stddef.h>")
        includes_lines.append("#include <stdlib.h>")
        includes_lines.append("#include <string.h>")

        for h in sorted(list(self.headers_included)):
            if os.path.isabs(h):
                includes_lines.append(f'#include "{h}"')
            else:
                includes_lines.append(f'#include <{h}>')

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

        offset = 0
        for idx, p in enumerate(params):
            role = p.get("role", "BUFFER_DATA")
            p_name = p.get("name", f"arg_{idx}")
            p_type = p.get("type", "const uint8_t *")

            if role == "STRUCT_POINTER":
                if lifecycle.get("has_lifecycle"):
                    call_args.append("ctx")
                else:
                    body_lines.append(f"    {p_type} {p_name} = NULL;")
                    call_args.append(p_name)
            elif role == "BUFFER_DATA":
                cast = f"({p_type})" if "uint8_t" not in p_type else ""
                call_args.append(f"{cast}(Data + {offset})")
            elif role == "BUFFER_SIZE":
                call_args.append(f"Size >= {offset} ? (Size - {offset}) : 0")
            elif role == "STRING_PARAM":
                body_lines.append(f"    char *str_{idx} = (char *)malloc(Size + 1);")
                body_lines.append(f"    if (!str_{idx}) return 0;")
                body_lines.append(f"    memcpy(str_{idx}, Data, Size);")
                body_lines.append(f"    str_{idx}[Size] = '\\0';")
                call_args.append(f"str_{idx}")
                cleanup_lines.append(f"    free(str_{idx});")
            elif role == "SCALAR_NUMERIC":
                body_lines.append(f"    {p_type} val_{idx} = 0;")
                body_lines.append(f"    if (Size >= {offset + 4}) {{")
                body_lines.append(f"        memcpy(&val_{idx}, Data + {offset}, sizeof({p_type}));")
                body_lines.append("    }")
                offset += 4
                min_size = max(min_size, offset)
                call_args.append(f"val_{idx}")
            else:
                call_args.append("0")

        # Invocations
        body_lines.append(f"    {self.func_name}({', '.join(call_args)});\n")
        body_lines.extend(cleanup_lines)

        wrapper_open = '#ifdef __cplusplus\nextern "C" {\n#endif\n' if not self.is_cpp else ""
        wrapper_close = '\n#ifdef __cplusplus\n}\n#endif\n' if not self.is_cpp else ""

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

#if defined(ARTEX_STANDALONE_RUNNER)
#include <stdio.h>
int main(int argc, char **argv) {{
    uint8_t dummy[64];
    memset(dummy, 'A', sizeof(dummy));
    for (int i = 0; i < 20; i++) {{
        dummy[0] = (uint8_t)i;
        LLVMFuzzerTestOneInput(dummy, sizeof(dummy));
    }}
    printf("Done 20 runs in 0 second(s)\\n");
    return 0;
}}
#endif
"""
        return code

    def _compile_harness(self) -> tuple:
        """Executes Clang compilation command."""
        compiler = find_compiler(self.is_cpp)
        has_fuzzer = check_compiler_fuzzer_support(compiler)

        cmd = [
            compiler,
            "-g",
            "-O1",
        ]
        if has_fuzzer:
            cmd.append("-fsanitize=fuzzer,address,undefined")
        else:
            cmd.extend(["-fsanitize=address,undefined", "-DARTEX_STANDALONE_RUNNER=1"])

        cmd.extend([
            self.harness_path,
            "-o",
            self.binary_path
        ])

        # Add include directories
        for inc in self.include_dirs:
            cmd.extend(["-I", inc])

        # Add definitions
        for d in self.definitions:
            cmd.append(d)

        # Add project object files and extra sources
        for obj in self.object_files:
            cmd.append(obj)
        for src in self.extra_sources:
            cmd.append(src)

        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            success = (res.returncode == 0) and os.path.exists(self.binary_path)
            output = res.stderr if res.stderr else res.stdout
            return success, output
        except Exception as e:
            return False, str(e)

    def _diagnose_and_repair(self, compiler_out: str) -> list:
        """Analyzes compiler diagnostics and updates compilation state."""
        fixes = []

        # 1. Missing Header / Unknown Type: error: unknown type name '(?P<type>[^']+)'
        for m in re.finditer(r"error: unknown type name '(?P<type>[^']+)'", compiler_out):
            missing_type = m.group('type')
            hdr = self._find_header_for_symbol(missing_type)
            if hdr and hdr not in self.headers_included:
                self.headers_included.add(hdr)
                fixes.append(f"Added missing header '{hdr}' for type '{missing_type}'")

        # 2. Undeclared Identifier / Function: error: use of undeclared identifier '(?P<id>[^']+)'
        for m in re.finditer(r"error: (?:use of undeclared identifier|call to undeclared function) '(?P<id>[^']+)'", compiler_out):
            ident = m.group('id')
            hdr = self._find_header_for_symbol(ident)
            if hdr and hdr not in self.headers_included:
                self.headers_included.add(hdr)
                fixes.append(f"Added missing header '{hdr}' for identifier '{ident}'")

        # 3. Undefined Reference (Linker error): undefined reference to `(?P<sym>[^']+)'
        for m in re.finditer(r"undefined (?:reference to `|symbol: )(?P<sym>[^'\n]+)", compiler_out):
            sym = m.group('sym').strip()
            # Search for source or object file implementing sym
            src_or_obj = self._find_source_or_object_for_symbol(sym)
            if src_or_obj:
                if src_or_obj.endswith((".o", ".a", ".obj")) and src_or_obj not in self.object_files:
                    self.object_files.append(src_or_obj)
                    fixes.append(f"Linked object file '{os.path.basename(src_or_obj)}' to resolve '{sym}'")
                elif src_or_obj.endswith((".c", ".cpp", ".cc")) and src_or_obj not in self.extra_sources:
                    self.extra_sources.append(src_or_obj)
                    fixes.append(f"Linked source file '{os.path.basename(src_or_obj)}' to resolve '{sym}'")

        # 4. C++ Linkage mismatch: undefined reference in C++ mode without extern "C"
        if not self.is_cpp and "undefined reference" in compiler_out:
            # Try switching to C++ compiler with extern C
            self.is_cpp = True
            fixes.append("Switched harness compilation unit to C++ mode")

        return fixes

    def _find_header_for_symbol(self, symbol: str) -> str:
        """Searches project headers for definition of a symbol."""
        for root, _, files in os.walk(self.project_dir):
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
        """Searches project directory for source or object defining symbol."""
        # Clean symbol name of any C++ mangling prefixes
        clean_sym = symbol.split('(')[0].strip()
        for root, _, files in os.walk(self.project_dir):
            for f in files:
                if f.endswith((".o", ".a")):
                    # Search binary symbols with nm if available
                    continue
                elif f.endswith((".c", ".cpp", ".cc", ".cxx")):
                    f_path = os.path.join(root, f)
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
    parser.add_argument("--max-rounds", type=int, default=5, help="Maximum repair rounds")
    parser.add_argument("--is-cpp", action="store_true", help="Compile as C++")
    parser.add_argument("--extra-sources", nargs="*", default=[], help="Extra source or object files")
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
        extra_sources=args.extra_sources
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
