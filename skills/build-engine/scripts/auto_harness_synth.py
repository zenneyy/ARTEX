#!/usr/bin/env python3
"""
auto_harness_synth.py - Autonomous Fuzz Harness Synthesizer & Linker
Generates robust, lifecycle-aware LLVMFuzzerTestOneInput targets and links them
against instrumented project objects using compilation database metadata.
"""

import os
import sys
import re
import json
import shlex
import shutil
import argparse
import subprocess
from pathlib import Path

HARNESS_TEMPLATE = """#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

{includes}

#ifdef __cplusplus
extern "C" {{
#endif

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {{
    if (Size < {min_size}) {{
        return 0;
    }}

{body}

    return 0;
}}

#ifdef __cplusplus
}}
#endif
"""


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _norm_type(p_type: str) -> str:
    return re.sub(r"\s+", " ", str(p_type or "")).strip()


def _infer_param_role(p: dict) -> str:
    if p.get("role"):
        return str(p["role"])
    pname = str(p.get("name") or "").lower()
    ptype = _norm_type(p.get("type") or "").lower()
    ptr_depth = ptype.count("*") + ptype.count("[]")
    if ptr_depth >= 2:
        return "OUTPUT_POINTER"
    if "ctx" in pname or "handle" in pname or "state" in pname or "context" in ptype:
        return "CONTEXT_HANDLE"
    if ("*" not in ptype and "&" not in ptype) and (
        "size_t" in ptype or pname in ("size", "len", "length", "cnt", "count", "sz")
    ):
        return "BUFFER_SIZE"
    if ptr_depth == 1:
        base_t = ptype.replace("const", "").replace("*", "").replace("[]", "").strip()
        if base_t in ("uint8_t", "unsigned char", "void", "byte", "signed char"):
            return "BUFFER_DATA"
        if base_t == "char":
            if any(h in pname for h in ("buf", "data", "bytes", "payload", "stream", "packet", "chunk")) or any(
                h in pname for h in ("len", "size")
            ):
                return "BUFFER_DATA"
            return "STRING_PARAM"
        if base_t in ("int", "long", "short", "uint32_t", "int32_t", "uint16_t", "int16_t", "uint64_t", "int64_t", "size_t", "ssize_t", "float", "double", "bool", "unsigned int", "unsigned long"):
            return "SCALAR_POINTER"
        return "CONTEXT_HANDLE"
    return "SCALAR_NUMERIC"


def _needs_data_cast(p_type: str) -> str:
    norm = _norm_type(p_type)
    if norm in ("const uint8_t *", "const uint8_t*"):
        return ""
    return f"({norm})" if norm else ""


def _strip_leading_const(p_type: str) -> str:
    norm = _norm_type(p_type)
    if norm.startswith("const "):
        return norm[len("const "):].strip()
    return norm


def generate_harness_body(func_info: dict, lifecycle_info: dict = None) -> tuple:
    """Synthesizes the C/C++ invocation logic and calculates minimum size."""
    raw_params = func_info.get("parameters") if func_info.get("parameters") is not None else func_info.get("params", [])
    params = [{**p, "role": _infer_param_role(p)} for p in (raw_params or [])]
    func_name = func_info["name"]

    has_lc = bool(
        lifecycle_info
        and lifecycle_info.get("init_func")
        and (lifecycle_info.get("cleanup_func") or lifecycle_info.get("free_func"))
    )

    # Simple case: 0 parameters
    if not params:
        return f"    {func_name}();", 0

    # Case 1: Single string parameter (e.g. parser taking null-terminated string)
    if not has_lc and len(params) == 1 and params[0]["role"] == "STRING_PARAM":
        cast = _needs_data_cast(params[0]["type"])
        arg_expr = f"{cast}buf" if "char *" not in _norm_type(params[0]["type"]) else "buf"
        body = f"""    char *buf = (char *)malloc(Size + 1);
    if (!buf) return 0;
    memcpy(buf, Data, Size);
    buf[Size] = '\\0';

    {func_name}({arg_expr});

    free(buf);"""
        return body, 1

    # Case 2: Standard buffer + size pair
    if not has_lc and len(params) == 2 and any(p["role"] == "BUFFER_DATA" for p in params) and any(p["role"] == "BUFFER_SIZE" for p in params):
        args_call = []
        for p in params:
            if p["role"] == "BUFFER_DATA":
                cast = _needs_data_cast(p["type"])
                args_call.append(f"{cast}Data")
            else:
                args_call.append("Size")
        body = f"    {func_name}({', '.join(args_call)});"
        return body, 1

    # Case 3: Single raw buffer without explicit length (bound to max size)
    if not has_lc and len(params) == 1 and params[0]["role"] == "BUFFER_DATA":
        cast = _needs_data_cast(params[0]["type"])
        body = f"    {func_name}({cast}Data);"
        return body, 1

    # Case 4: Complex multi-parameter with slicing (two-pass scalar-first layout to prevent overlap)
    lines = []
    scalar_offsets = {}
    scalar_sizes = {}
    total_scalar_bytes = 0
    for i, p in enumerate(params):
        role = p["role"]
        p_type = _norm_type(p.get("type", "int"))
        if role in ("SCALAR_NUMERIC", "SCALAR", "SCALAR_POINTER"):
            pt_low = p_type.lower()
            if "64" in pt_low or "long" in pt_low or "size_t" in pt_low or "double" in pt_low:
                size_bytes = 8
            elif "short" in pt_low or "16" in pt_low:
                size_bytes = 2
            elif "char" in pt_low or "8" in pt_low or "bool" in pt_low:
                size_bytes = 1
            else:
                size_bytes = 4
            scalar_offsets[i] = total_scalar_bytes
            scalar_sizes[i] = size_bytes
            total_scalar_bytes += size_bytes

    buf_offset = total_scalar_bytes
    min_size = total_scalar_bytes
    call_args = []

    for i, p in enumerate(params):
        role = p["role"]
        p_name = re.sub(r"[^A-Za-z0-9_]", "_", str(p.get("name") or f"p{i}"))
        p_type = _norm_type(p.get("type", "const uint8_t *"))

        if role in ("SCALAR_NUMERIC", "SCALAR"):
            sc_off = scalar_offsets[i]
            sc_sz = scalar_sizes[i]
            var_name = f"arg_{p_name}"
            decl_type = _strip_leading_const(p_type) or "int"
            lines.append(f"    {decl_type} {var_name} = 0;")
            lines.append(f"    memcpy(&{var_name}, Data + {sc_off}, sizeof({decl_type}) <= {sc_sz} ? sizeof({decl_type}) : {sc_sz});")
            call_args.append(var_name)

        elif role == "SCALAR_POINTER":
            sc_off = scalar_offsets[i]
            sc_sz = scalar_sizes[i]
            var_name = f"arg_{p_name}_val"
            base_decl = _strip_leading_const(p_type.replace("*", "").strip()) or "int"
            lines.append(f"    {base_decl} {var_name} = 0;")
            lines.append(f"    memcpy(&{var_name}, Data + {sc_off}, sizeof({base_decl}) <= {sc_sz} ? sizeof({base_decl}) : {sc_sz});")
            call_args.append(f"&{var_name}")

        elif role == "OUTPUT_POINTER":
            var_name = f"arg_{p_name}_out"
            inner_type = p_type.replace("*", "", 1).strip() if "*" in p_type else "void *"
            if not inner_type:
                inner_type = "void *"
            lines.append(f"    {inner_type} {var_name} = NULL;")
            call_args.append(f"&{var_name}")

        elif role == "BUFFER_DATA":
            var_name = f"arg_{p_name}"
            cast = _needs_data_cast(p_type)
            lines.append(f"    {p_type} {var_name} = {cast}(Data + {buf_offset});")
            call_args.append(var_name)

        elif role == "BUFFER_SIZE":
            var_name = f"arg_{p_name}"
            lines.append(f"    size_t {var_name} = Size >= {buf_offset} ? (Size - {buf_offset}) : 0;")
            call_args.append(var_name)

        elif role == "STRING_PARAM":
            var_name = f"arg_{p_name}"
            lines.append(f"    size_t {var_name}_len = Size >= {buf_offset} ? (Size - {buf_offset}) : 0;")
            lines.append(f"    char *{var_name} = (char *)malloc({var_name}_len + 1);")
            lines.append(f"    if (!{var_name}) return 0;")
            lines.append(f"    if ({var_name}_len > 0) memcpy({var_name}, Data + {buf_offset}, {var_name}_len);")
            lines.append(f"    {var_name}[{var_name}_len] = '\\0';")
            call_args.append(var_name)

        elif role in ("CONTEXT_HANDLE", "STRUCT_POINTER"):
            if has_lc and ("ctx" in p_name.lower() or "handle" in p_name.lower() or "state" in p_name.lower() or not any(
                "ctx" in str(q.get("name") or "").lower() for q in params
            )):
                call_args.append(f"({p_type})ctx" if p_type and p_type != "void *" else "ctx")
            else:
                lines.append(f"    {p_type} arg_{p_name} = NULL;")
                call_args.append(f"arg_{p_name}")

        else:
            decl_type = _strip_leading_const(p_type) or "int"
            lines.append(f"    {decl_type} arg_{p_name} = 0;")
            call_args.append(f"arg_{p_name}")

    # Check if there is an initialization lifecycle wrapper
    if has_lc:
        init_fn = lifecycle_info["init_func"]
        cleanup_fn = lifecycle_info.get("cleanup_func") or lifecycle_info.get("free_func")
        init_call = lifecycle_info.get("init_call") or f"{init_fn}()"
        free_call = lifecycle_info.get("free_call") or f"{cleanup_fn}(ctx)"
        lines.insert(0, f"    void *ctx = {init_call};")
        lines.insert(1, "    if (!ctx) return 0;")
        # Inject ctx into any context/struct handle parameter slot, or fallback first arg
        injected_ctx = False
        for i, p in enumerate(params):
            role = str(p.get("role") or "")
            p_type = _norm_type(p.get("type") or "void *")
            pname = str(p.get("name") or "").lower()
            if role in ("CONTEXT_HANDLE", "STRUCT_POINTER") or "ctx" in pname or "handle" in pname or "state" in pname:
                call_args[i] = f"({p_type})ctx" if p_type and p_type != "void *" else "ctx"
                injected_ctx = True
                break
        if not injected_ctx:
            if not call_args:
                call_args = ["ctx"]
            elif lifecycle_info.get("pass_ctx_first", True):
                p0_type = _norm_type(params[0].get("type") or "void *") if params else "void *"
                call_args[0] = f"({p0_type})ctx" if p0_type != "void *" else "ctx"
        lines.append(f"    {func_name}({', '.join(call_args)});")
        lines.append(f"    {free_call};")
    else:
        lines.append(f"    {func_name}({', '.join(call_args)});")

    # Clean up any allocated string params
    for i, p in enumerate(params):
        if p["role"] == "STRING_PARAM":
            p_name = re.sub(r"[^A-Za-z0-9_]", "_", str(p.get("name") or f"p{i}"))
            lines.append(f"    free(arg_{p_name});")

    return "\n".join(lines), max(1, min_size)


def synthesize_harness_code(func_info: dict, target_header: str, lifecycle_info: dict = None) -> str:
    """Generates complete harness source string preserving header subdirectories."""
    header_inc = ""
    if target_header:
        norm_hdr = str(target_header).replace("\\", "/")
        header_inc = f'#include "{norm_hdr}"'

    body, min_size = generate_harness_body(func_info, lifecycle_info)

    code = HARNESS_TEMPLATE.format(
        includes=header_inc,
        min_size=min_size,
        body=body
    )
    return code


def _resolve_compiler(is_cpp: bool = False) -> str:
    env_var = "CXX" if is_cpp else "CC"
    env_c = os.environ.get(env_var, "").strip()
    if env_c:
        return env_c
    cands = ["clang++", "g++", "c++"] if is_cpp else ["clang", "gcc", "cc"]
    for c in cands:
        found = shutil.which(c)
        if found:
            return found
    return "clang++" if is_cpp else "clang"


def _file_defines_main(path: str) -> bool:
    if not path or not os.path.isfile(path) or not path.endswith((".c", ".cc", ".cpp", ".cxx")):
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            txt = f.read()
        return bool(re.search(r"\b(?:int|void)\s+main\s*\(", txt))
    except Exception:
        return False


def compile_and_link_harness(
    harness_path: str,
    output_bin: str,
    manifest: dict,
    is_cpp: bool = False,
    extra_sources: list = None
) -> dict:
    """Invokes clang/gcc with ASan/libFuzzer flags and project compilation metadata."""
    compiler = _resolve_compiler(is_cpp=is_cpp)
    if os.name == "nt" and not output_bin.lower().endswith(".exe"):
        output_bin = output_bin + ".exe"

    inc_flags = []
    for inc in manifest.get("include_dirs", []):
        if inc:
            inc_flags.append(f"-I{inc}")

    def_flags = []
    for d in manifest.get("definitions", []):
        if d:
            d_str = str(d)
            def_flags.append(d_str if d_str.startswith("-D") else f"-D{d_str}")

    c_flags = []
    for cf in manifest.get("c_flags", []):
        cf_s = str(cf).strip()
        if not cf_s or cf_s in ("-c", "-Werror") or cf_s.startswith(("-o", "-fsanitize")):
            continue
        c_flags.append(cf_s)

    # Include project objects/sources + extra_sources; skip existing files that define main()
    link_items = []
    seen_items = set()
    base_list = manifest.get("objects") or manifest.get("sources") or []
    for item in list(base_list) + list(extra_sources or []):
        s_item = str(item).strip()
        if not s_item or s_item in seen_items:
            continue
        if os.path.isfile(s_item) and _file_defines_main(s_item):
            continue
        seen_items.add(s_item)
        link_items.append(s_item)

    lib_flags = manifest.get("libraries", [])

    is_clang = "clang" in os.path.basename(compiler).lower()
    san_flags = ["-fsanitize=fuzzer,address,undefined"] if is_clang else ["-fsanitize=address,undefined"]

    cmd = [
        compiler,
        "-O1",
        "-g",
        *san_flags,
        "-fno-omit-frame-pointer",
        *c_flags,
        harness_path,
    ]
    cmd.extend(inc_flags)
    cmd.extend(def_flags)
    cmd.extend(link_items)
    cmd.extend(lib_flags)
    cmd.extend(["-o", output_bin])

    cmd_str = subprocess.list2cmdline([str(c) for c in cmd]) if os.name == "nt" else " ".join(shlex.quote(str(c)) for c in cmd)

    try:
        res = subprocess.run(
            [str(c) for c in cmd],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_scaled_timeout(120.0),
        )
        success = os.path.exists(output_bin) and res.returncode == 0
        return {
            "success": success,
            "returncode": res.returncode,
            "command": cmd_str,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "binary_path": os.path.abspath(output_bin) if success else ""
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "success": False,
            "returncode": -1,
            "command": cmd_str,
            "stdout": "",
            "stderr": f"Compilation timed out: {exc}",
            "binary_path": "",
        }


def _match_lifecycle_pair(func_name: str, func_info: dict, lifecycle_pairs: list) -> dict:
    if not lifecycle_pairs:
        return None
    fn_low = func_name.lower()
    params = [{**p, "role": _infer_param_role(p)} for p in (func_info.get("parameters") or [])]
    ctx_params = [p for p in params if p["role"] in ("CONTEXT_HANDLE", "STRUCT_POINTER")]
    ctx_types = " ".join(str(p.get("type") or "").lower() for p in ctx_params)

    for lp in lifecycle_pairs:
        if lp.get("target_func") == func_name:
            return lp
    for lp in lifecycle_pairs:
        prefix = str(lp.get("prefix") or "").lower()
        st_type = str(lp.get("struct_type") or "").lower()
        if prefix and (prefix in fn_low or (ctx_params and (prefix in ctx_types or (st_type and st_type in ctx_types)))):
            return lp
    if ctx_params and len(lifecycle_pairs) == 1:
        return lifecycle_pairs[0]
    for lp in lifecycle_pairs:
        if lp.get("init_func") == func_name or lp.get("cleanup_func") == func_name or lp.get("free_func") == func_name:
            return lp
    return None


def main():
    parser = argparse.ArgumentParser(description="Autonomous Fuzz Harness Synthesizer & Linker")
    parser.add_argument("--func-name", required=True, help="Target function to fuzz")
    parser.add_argument("--header", help="Target header file")
    parser.add_argument("--signatures-json", help="Path to type_extractor.py signatures output")
    parser.add_argument("--manifest-json", help="Path to build_manifest.json from build_interceptor.py")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Output directory")
    parser.add_argument("--compile", action="store_true", help="Compile and link harness immediately")
    parser.add_argument("--is-cpp", action="store_true", help="Compile harness as C++")
    parser.add_argument("--extra-sources", nargs="*", default=[], help="Extra source/object files to link")

    args = parser.parse_args()

    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)

    # 1. Resolve function signature
    func_info = None
    lifecycle_info = None

    if args.signatures_json and os.path.exists(args.signatures_json):
        with open(args.signatures_json, "r", encoding="utf-8", errors="replace") as f:
            sig_data = json.load(f)
            candidates = sig_data.get("fuzzable_candidates", [])
            for c in candidates:
                if c["name"] == args.func_name:
                    func_info = c
                    break
            if not func_info:
                func_info = {
                    "name": args.func_name,
                    "parameters": [
                        {"name": "buf", "type": "const uint8_t *", "role": "BUFFER_DATA"},
                        {"name": "len", "type": "size_t", "role": "BUFFER_SIZE"}
                    ]
                }
            lifecycle_info = _match_lifecycle_pair(
                args.func_name, func_info, sig_data.get("lifecycle_pairs", [])
            )

    if not func_info:
        # Construct fallback signature assuming standard (Data, Size) buffer
        func_info = {
            "name": args.func_name,
            "parameters": [
                {"name": "buf", "type": "const uint8_t *", "role": "BUFFER_DATA"},
                {"name": "len", "type": "size_t", "role": "BUFFER_SIZE"}
            ]
        }

    # 2. Synthesize harness source
    harness_code = synthesize_harness_code(func_info, args.header, lifecycle_info)

    ext = ".cpp" if args.is_cpp else ".c"
    harness_file = os.path.join(out_dir, f"fuzz_{args.func_name}{ext}")
    with open(harness_file, "w", encoding="utf-8") as f:
        f.write(harness_code)

    # 3. Read manifest if provided
    manifest = {}
    if args.manifest_json and os.path.exists(args.manifest_json):
        with open(args.manifest_json, "r", encoding="utf-8", errors="replace") as f:
            manifest = json.load(f)

    # 4. Optional compilation
    compile_result = None
    output_bin = os.path.join(out_dir, f"fuzzer_{args.func_name}")
    if args.compile:
        compile_result = compile_and_link_harness(
            harness_file,
            output_bin,
            manifest,
            is_cpp=args.is_cpp,
            extra_sources=args.extra_sources
        )

    result = {
        "status": "success",
        "harness_file": os.path.abspath(harness_file),
        "target_function": args.func_name,
        "compilation": compile_result
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
