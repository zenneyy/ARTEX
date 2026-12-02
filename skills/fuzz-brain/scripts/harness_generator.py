#!/usr/bin/env python3
"""
harness_generator.py - Automated Fuzz Harness Synthesizer
Generates LLVMFuzzerTestOneInput targets and clang compilation recipes.
"""

import sys
import os
import json
import argparse
import re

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

def generate_harness(target_header, target_function, min_size=4, is_string=False):
    includes = f'#include "{os.path.basename(target_header)}"' if target_header else ""
    
    if is_string:
        body = f"""    char *buf = (char *)malloc(Size + 1);
    if (!buf) return 0;
    memcpy(buf, Data, Size);
    buf[Size] = '\\0';

    {target_function}(buf);

    free(buf);"""
    else:
        body = f"""    {target_function}(Data, Size);"""

    return HARNESS_TEMPLATE.format(
        includes=includes,
        min_size=min_size,
        body=body
    )

def generate_build_command(harness_path, source_files, output_binary, is_cpp=False):
    compiler = "clang++" if is_cpp else "clang"
    sources = " ".join([harness_path] + source_files)
    cmd = (
        f"{compiler} -O1 -g -fsanitize=fuzzer,address,undefined "
        f"-fno-omit-frame-pointer {sources} -o {output_binary}"
    )
    return cmd

def main():
    parser = argparse.ArgumentParser(description="Autonomous Fuzz Harness Synthesizer")
    parser.add_argument("--header", help="Target header file path", default="")
    parser.add_argument("--func", required=True, help="Target function name to fuzz")
    parser.add_argument("--sources", nargs="+", help="Source files to link against", default=[])
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Output directory")
    parser.add_argument("--is-string", action="store_true", help="Pass null-terminated string instead of raw buffer")
    parser.add_argument("--is-cpp", action="store_true", help="Compile as C++")
    parser.add_argument("--min-size", type=int, default=4, help="Minimum buffer size")

    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    harness_code = generate_harness(args.header, args.func, min_size=args.min_size, is_string=args.is_string)
    
    harness_file = os.path.join(args.out_dir, "fuzz_harness.c" if not args.is_cpp else "fuzz_harness.cpp")
    with open(harness_file, "w", encoding="utf-8") as f:
        f.write(harness_code)

    output_bin = os.path.join(args.out_dir, "fuzzer_bin")
    build_cmd = generate_build_command(harness_file, args.sources, output_bin, is_cpp=args.is_cpp)

    result = {
        "status": "success",
        "harness_file": os.path.abspath(harness_file),
        "output_binary": os.path.abspath(output_bin),
        "build_command": build_cmd
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
