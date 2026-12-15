#!/usr/bin/env python3
"""
auto_harness_synth.py - Autonomous Fuzz Harness Synthesizer & Linker
Generates robust, lifecycle-aware LLVMFuzzerTestOneInput targets and links them
against instrumented project objects using compilation database metadata.
"""

import os
import sys
import json
import shlex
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

def _infer_param_role(p: dict) -> str:
    if p.get("role"):
        return str(p["role"])
    pname = str(p.get("name") or "").lower()
    ptype = str(p.get("type") or "").lower()
    if "ctx" in pname or "handle" in pname or "state" in pname or "context" in ptype:
        return "CONTEXT_HANDLE"
    if "size_t" in ptype or pname in ("size", "len", "length", "cnt", "count"):
        return "BUFFER_SIZE"
    if "*" in ptype and ("uint8" in ptype or "void" in ptype or "buf" in pname or "data" in pname):
        return "BUFFER_DATA"
    if "char *" in ptype or "char*" in ptype:
        return "STRING_PARAM"
    return "SCALAR_NUMERIC"


def generate_harness_body(func_info: dict, lifecycle_info: dict = None) -> tuple:
    """Synthesizes the C/C++ invocation logic and calculates minimum size."""
    raw_params = func_info.get("parameters") if func_info.get("parameters") is not None else func_info.get("params", [])
    params = [{**p, "role": _infer_param_role(p)} for p in (raw_params or [])]
    func_name = func_info["name"]

    # Simple case: 0 parameters
    if not params:
        return f"    {func_name}();", 0

    # Case 1: Single string parameter (e.g. parser taking null-terminated string)
    if len(params) == 1 and params[0]["role"] == "STRING_PARAM":
        body = f"""    char *buf = (char *)malloc(Size + 1);
    if (!buf) return 0;
    memcpy(buf, Data, Size);
    buf[Size] = '\\0';

    {func_name}(buf);

    free(buf);"""
        return body, 1

    # Case 2: Standard buffer + size pair
    if len(params) == 2 and any(p["role"] == "BUFFER_DATA" for p in params) and any(p["role"] == "BUFFER_SIZE" for p in params):
        args_call = []
        for p in params:
            if p["role"] == "BUFFER_DATA":
                cast = f"({p['type']})" if p['type'] != "const uint8_t*" else ""
                args_call.append(f"{cast}Data")
            else:
                args_call.append("Size")
        body = f"    {func_name}({', '.join(args_call)});"
        return body, 1

    # Case 3: Single raw buffer without explicit length (bound to max size)
    if len(params) == 1 and params[0]["role"] == "BUFFER_DATA":
        cast = f"({params[0]['type']})" if params[0]['type'] != "const uint8_t*" else ""
        body = f"    {func_name}({cast}Data);"
        return body, 1

    # Case 4: Complex multi-parameter with slicing (two-pass scalar-first layout to prevent overlap)
    lines = []
    scalar_offsets = {}
    scalar_sizes = {}
    total_scalar_bytes = 0
    for i, p in enumerate(params):
        role = p["role"]
        p_type = p["type"]
        if role in ("SCALAR_NUMERIC", "SCALAR"):
            pt_low = p_type.lower()
            if "short" in pt_low or "16" in pt_low:
                size_bytes = 2
            elif "char" in pt_low or "8" in pt_low or "bool" in pt_low:
                size_bytes = 1
            elif "64" in pt_low or "long" in pt_low or "size_t" in pt_low or "double" in pt_low:
                size_bytes = 8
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
        p_name = p["name"]
        p_type = p["type"]

        if role in ("SCALAR_NUMERIC", "SCALAR"):
            sc_off = scalar_offsets[i]
            sc_sz = scalar_sizes[i]
            var_name = f"arg_{p_name}"
            lines.append(f"    {p_type} {var_name} = 0;")
            lines.append(f"    memcpy(&{var_name}, Data + {sc_off}, sizeof({p_type}) <= {sc_sz} ? sizeof({p_type}) : {sc_sz});")
            call_args.append(var_name)

        elif role == "BUFFER_DATA":
            var_name = f"arg_{p_name}"
            cast = f"({p_type})" if p_type != "const uint8_t *" else ""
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

        else:
            # Fallback scalar or zero initialization
            lines.append(f"    {p_type} arg_{p_name} = 0;")
            call_args.append(f"arg_{p_name}")

    # Check if there is an initialization lifecycle wrapper
    if lifecycle_info and "init_func" in lifecycle_info and "cleanup_func" in lifecycle_info:
        init_call = f"    void *ctx = {lifecycle_info['init_func']}();"
        lines.insert(0, init_call)
        lines.insert(1, "    if (!ctx) return 0;")
        # Inject ctx into any context/struct handle parameter slot, or fallback first arg/arg_ctx
        injected_ctx = False
        for i, p in enumerate(params):
            role = str(p.get("role") or "")
            p_type = str(p.get("type") or "void *")
            pname = str(p.get("name") or "").lower()
            if role in ("CONTEXT_HANDLE", "STRUCT_POINTER") or "ctx" in pname or "handle" in pname or "state" in pname:
                call_args[i] = f"({p_type})ctx" if p_type and p_type != "void *" else "ctx"
                injected_ctx = True
                break
        if not injected_ctx:
            if not call_args:
                call_args = ["ctx"]
            elif lifecycle_info.get("pass_ctx_first", True):
                p0_type = str(params[0].get("type") or "void *") if params else "void *"
                call_args[0] = f"({p0_type})ctx" if p0_type != "void *" else "ctx"
        lines.append(f"    {func_name}({', '.join(call_args)});")
        lines.append(f"    {lifecycle_info['cleanup_func']}(ctx);")
    else:
        lines.append(f"    {func_name}({', '.join(call_args)});")

    # Clean up any allocated string params
    for p in params:
        if p["role"] == "STRING_PARAM":
            lines.append(f"    free(arg_{p['name']});")

    return "\n".join(lines), max(1, min_size)

def synthesize_harness_code(func_info: dict, target_header: str, lifecycle_info: dict = None) -> str:
    """Generates complete harness source string."""
    header_inc = ""
    if target_header:
        # If relative or base header name
        header_inc = f'#include "{os.path.basename(target_header)}"'

    body, min_size = generate_harness_body(func_info, lifecycle_info)
    
    code = HARNESS_TEMPLATE.format(
        includes=header_inc,
        min_size=min_size,
        body=body
    )
    return code

def compile_and_link_harness(
    harness_path: str,
    output_bin: str,
    manifest: dict,
    is_cpp: bool = False,
    extra_sources: list = None
) -> dict:
    """Invokes clang with ASan/libFuzzer flags and project compilation metadata."""
    compiler = "clang++" if is_cpp else "clang"
    
    inc_flags = []
    for inc in manifest.get("include_dirs", []):
        inc_flags.append(f"-I{inc}")

    def_flags = []
    for d in manifest.get("definitions", []):
        def_flags.append(f"-D{d}")

    # Include project objects or sources + extra_sources without dropping base objects/sources
    link_items = []
    seen_items = set()
    base_list = manifest.get("objects") or manifest.get("sources") or []
    for item in list(base_list) + list(extra_sources or []):
        s_item = str(item).strip()
        if s_item and s_item not in seen_items:
            seen_items.add(s_item)
            link_items.append(s_item)

    lib_flags = manifest.get("libraries", [])

    cmd = [
        compiler,
        "-O1",
        "-g",
        "-fsanitize=fuzzer,address,undefined",
        "-fno-omit-frame-pointer",
        harness_path,
    ]
    cmd.extend(inc_flags)
    cmd.extend(def_flags)
    cmd.extend(link_items)
    cmd.extend(lib_flags)
    cmd.extend(["-o", output_bin])

    cmd_str = " ".join([shlex.quote(str(c)) for c in cmd])

    res = subprocess.run([str(c) for c in cmd], shell=False, capture_output=True, text=True)

    success = os.path.exists(output_bin) and res.returncode == 0
    return {
        "success": success,
        "returncode": res.returncode,
        "command": cmd_str,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "binary_path": os.path.abspath(output_bin) if success else ""
    }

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
        with open(args.signatures_json, "r", encoding="utf-8") as f:
            sig_data = json.load(f)
            candidates = sig_data.get("fuzzable_candidates", [])
            for c in candidates:
                if c["name"] == args.func_name:
                    func_info = c
                    break
            # Check lifecycle pairs
            for lp in sig_data.get("lifecycle_pairs", []):
                if lp.get("init_func") == args.func_name or lp.get("cleanup_func") == args.func_name:
                    lifecycle_info = lp
                    break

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
        with open(args.manifest_json, "r", encoding="utf-8") as f:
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
