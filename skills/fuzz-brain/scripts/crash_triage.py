#!/usr/bin/env python3
"""
crash_triage.py - AddressSanitizer Crash Triage & Root Cause Extractor
Parses ASan/UBSan crash dumps, calculates primitive classifications, and generates PoVs.
"""

import sys
import os
import re
import json
import argparse

CRASH_TYPE_MAP = {
    "heap-use-after-free": ("MEMORY_CORRUPTION", "Use-After-Free (UAF)"),
    "heap-buffer-overflow": ("MEMORY_CORRUPTION", "Heap Buffer Overflow"),
    "stack-buffer-overflow": ("MEMORY_CORRUPTION", "Stack Buffer Overflow"),
    "global-buffer-overflow": ("MEMORY_CORRUPTION", "Global Buffer Overflow"),
    "SEGV": ("MEMORY_CORRUPTION", "Segmentation Fault / Null Pointer Dereference"),
    "double-free": ("MEMORY_CORRUPTION", "Double Free"),
    "out-of-bounds": ("ARBITRARY_READ", "Out of Bounds Access"),
}

def parse_asan_trace(trace_text):
    info = {
        "is_asan": False,
        "crash_type": "UNKNOWN",
        "primitive_class": "MEMORY_CORRUPTION",
        "description": "Unclassified Crash",
        "fault_address": "",
        "access_type": "UNKNOWN",
        "access_size": 0,
        "stack_frames": [],
        "alloc_trace": [],
        "free_trace": [],
        "exploitability": "UNKNOWN"
    }

    # Match ASan / MSan / TSan / UBSan / Jazzer headers
    header_match = re.search(r"ERROR:\s*AddressSanitizer:\s*([\w\-]+)(?:\s+on\s+(?:unknown\s+)?address\s+(0x[0-9a-fA-F]+))?", trace_text)
    msan_match = re.search(r"WARNING:\s*MemorySanitizer:\s*([\w\-]+)", trace_text)
    tsan_match = re.search(r"WARNING:\s*ThreadSanitizer:\s*([\w\- ]+)", trace_text)
    ubsan_match = re.search(r"runtime error:\s*([^\r\n]+)", trace_text)
    if header_match:
        info["is_asan"] = True
        raw_type = header_match.group(1)
        info["crash_type"] = raw_type
        info["fault_address"] = header_match.group(2) or ""

        # Map to formal PrimitiveClass
        for k, (p_class, desc) in CRASH_TYPE_MAP.items():
            if k in raw_type.lower():
                info["primitive_class"] = p_class
                info["description"] = desc
                break
    elif msan_match:
        info["is_asan"] = True
        info["crash_type"] = "msan-" + msan_match.group(1)
        info["primitive_class"] = "INFO_LEAK"
        info["description"] = "MemorySanitizer: " + msan_match.group(1)
    elif tsan_match:
        info["is_asan"] = True
        info["crash_type"] = tsan_match.group(1).strip()
        info["primitive_class"] = "CONCURRENCY"
        info["description"] = "ThreadSanitizer: " + tsan_match.group(1).strip()
    elif ubsan_match:
        info["is_asan"] = True
        info["crash_type"] = "undefined-behavior"
        info["primitive_class"] = "MEMORY_CORRUPTION"
        info["description"] = "UBSan: " + ubsan_match.group(1).strip()

    # Match access type: READ of size 8 / WRITE of size 4
    access_match = re.search(r"(READ|WRITE) of size (\d+)", trace_text)
    if access_match:
        info["access_type"] = access_match.group(1)
        info["access_size"] = int(access_match.group(2))
        if info["access_type"] == "WRITE":
            info["exploitability"] = "HIGH (Controlled Write)"
        elif info["access_type"] == "READ":
            info["exploitability"] = "MEDIUM (Information Leak / Memory Read)"
    elif "SEGV on unknown address 0x000000000000" in trace_text:
        info["exploitability"] = "LOW (Null Pointer Dereference / DoS)"

    # Extract primary crash stack trace frames: #0 0x... in func file:line
    frames = re.findall(r"#\d+\s+(0x[0-9a-fA-F]+)\s+in\s+([^\n\r]+)", trace_text)
    for addr, location in frames[:5]:
        info["stack_frames"].append(f"{addr} in {location.strip()}")

    return info

def generate_pov_reproducer(out_dir, binary_path, crash_input_path):
    pov_script = os.path.join(out_dir, "reproduce_pov.py")
    script_content = f"""#!/usr/bin/env python3
import subprocess
import sys

def main():
    binary = {repr(binary_path)}
    crash_input = {repr(crash_input_path)}

    cmd = [binary, crash_input]
    print(f"[*] Executing PoV reproducer: {{' '.join(cmd)}}")
    res = subprocess.run(cmd, capture_output=True)
    stderr_out = res.stderr.decode("utf-8", errors="replace")

    if "AddressSanitizer" in stderr_out or "MemorySanitizer" in stderr_out or "ThreadSanitizer" in stderr_out or "runtime error:" in stderr_out or "FuzzerSecurityIssue" in stderr_out or res.returncode < 0:
        print("[+] VERIFIED: Crash reproduced successfully (Sanitizer triggered / Non-zero exit)")
        print(stderr_out[:500])
        sys.exit(0)
    else:
        print("[-] FAILED: Target did not trigger expected sanitizer crash")
        sys.exit(1)

if __name__ == "__main__":
    main()
"""
    with open(pov_script, "w", encoding="utf-8") as f:
        f.write(script_content)
    return pov_script

def main():
    parser = argparse.ArgumentParser(description="AddressSanitizer Crash Triage & PoV Synthesizer")
    parser.add_argument("--trace-file", help="File containing raw ASan stderr output")
    parser.add_argument("--crash-input", default="", help="Input file that caused the crash")
    parser.add_argument("--binary", default="", help="Target binary path")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Output directory")

    args = parser.parse_args()
    trace_text = ""
    if args.trace_file and os.path.isfile(args.trace_file):
        with open(args.trace_file, "r", encoding="utf-8", errors="replace") as f:
            trace_text = f.read()
    else:
        trace_text = sys.stdin.read()

    info = parse_asan_trace(trace_text)
    os.makedirs(args.out_dir, exist_ok=True)

    pov_file = ""
    if args.binary and args.crash_input:
        pov_file = generate_pov_reproducer(args.out_dir, args.binary, args.crash_input)

    output = {
        "status": "success",
        "triage": info,
        "pov_reproducer": os.path.abspath(pov_file) if pov_file else ""
    }
    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    main()
