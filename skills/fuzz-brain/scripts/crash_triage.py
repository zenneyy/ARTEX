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
    "heap-use-after-free": ("MEMORY_CORRUPTION", "Use-After-Free (UAF)", "CRITICAL"),
    "heap-buffer-overflow": ("MEMORY_CORRUPTION", "Heap Buffer Overflow", "HIGH"),
    "stack-buffer-overflow": ("MEMORY_CORRUPTION", "Stack Buffer Overflow", "HIGH"),
    "global-buffer-overflow": ("MEMORY_CORRUPTION", "Global Buffer Overflow", "HIGH"),
    "stack-use-after-scope": ("MEMORY_CORRUPTION", "Stack Use-After-Scope", "MEDIUM"),
    "stack-overflow": ("RESOURCE_EXHAUSTION", "Stack Overflow / Exhaustion", "LOW"),
    "double-free": ("MEMORY_CORRUPTION", "Double Free", "CRITICAL"),
    "bad-free": ("MEMORY_CORRUPTION", "Bad / Invalid Free", "HIGH"),
    "SEGV": ("MEMORY_CORRUPTION", "Segmentation Fault / Null Pointer Dereference", "MEDIUM"),
    "out-of-bounds": ("ARBITRARY_READ", "Out of Bounds Access", "HIGH"),
    "null-dereference": ("NULL_POINTER", "Null Pointer Dereference", "LOW"),
}


def normalize_exploitability_tier(raw: str) -> str:
    """Extract canonical exploitability tier (CRITICAL, EXPLOITABLE, HIGH, MEDIUM, LOW, UNKNOWN)."""
    up = (raw or "").strip().upper()
    if not up:
        return "UNKNOWN"
    for tier in ("CRITICAL", "EXPLOITABLE", "HIGH", "MEDIUM", "LOW"):
        if up == tier or up.startswith(tier + " ") or up.startswith(tier + "(") or up.startswith(tier + ":"):
            return tier
    return "UNKNOWN"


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
        "exploitability": "UNKNOWN",
        "exploitability_tier": "UNKNOWN",
    }

    # Match ASan / MSan / TSan / UBSan / Jazzer / DEADLYSIGNAL headers
    header_match = re.search(
        r"ERROR:\s*AddressSanitizer:\s*(?:attempting\s+)?([\w\-]+)(?:\s+on\s+(?:(?:unknown\s+)?address\s+)?(0x[0-9a-fA-F]+))?",
        trace_text,
    )
    msan_match = re.search(r"WARNING:\s*MemorySanitizer:\s*([\w\-]+)", trace_text)
    tsan_match = re.search(r"WARNING:\s*ThreadSanitizer:\s*([\w\- ]+)", trace_text)
    ubsan_match = re.search(r"runtime error:\s*([^\r\n]+)", trace_text)
    jazzer_match = re.search(r"FuzzerSecurityIssue\w+:\s*([^\r\n]+)", trace_text)
    segv_match = re.search(r"(?:AddressSanitizer|MemorySanitizer|libFuzzer):\s*(?:DEADLYSIGNAL|deadly signal).*?(SEGV|SIGSEGV|SIGBUS|SIGFPE|SIGABRT)?", trace_text, re.S)

    if header_match:
        info["is_asan"] = True
        raw_type = header_match.group(1)
        info["crash_type"] = raw_type
        info["fault_address"] = header_match.group(2) or ""

        # Map to formal PrimitiveClass and baseline exploitability tier
        for k, (p_class, desc, tier) in CRASH_TYPE_MAP.items():
            if k.lower() in raw_type.lower():
                info["primitive_class"] = p_class
                info["description"] = desc
                info["exploitability"] = f"{tier} ({desc})"
                break
    elif msan_match:
        info["is_asan"] = True
        info["crash_type"] = "msan-" + msan_match.group(1)
        info["primitive_class"] = "INFO_LEAK"
        info["description"] = "MemorySanitizer: " + msan_match.group(1)
        info["exploitability"] = "HIGH (Uninitialized Memory Use / Oracle)"
    elif tsan_match:
        info["is_asan"] = True
        info["crash_type"] = tsan_match.group(1).strip()
        info["primitive_class"] = "CONCURRENCY"
        info["description"] = "ThreadSanitizer: " + tsan_match.group(1).strip()
        info["exploitability"] = "HIGH (Data Race / Concurrency)"
    elif ubsan_match:
        info["is_asan"] = True
        info["crash_type"] = "undefined-behavior"
        info["primitive_class"] = "INTEGER_CORRUPTION"
        info["description"] = "UBSan: " + ubsan_match.group(1).strip()
        info["exploitability"] = "HIGH (Undefined Behavior)"
    elif jazzer_match:
        info["is_asan"] = True
        info["crash_type"] = "jazzer-security-issue"
        info["primitive_class"] = "CODE_EXECUTION"
        info["description"] = "Jazzer: " + jazzer_match.group(1).strip()
        info["exploitability"] = "CRITICAL (JVM Security Sanitizer Hit)"
    elif segv_match:
        info["is_asan"] = True
        info["crash_type"] = (segv_match.group(1) or "SEGV").strip()
        info["exploitability"] = "MEDIUM (Fatal Signal)"

    is_null_page = False
    if info["fault_address"]:
        try:
            is_null_page = int(info["fault_address"], 16) < 0x1000
        except ValueError:
            is_null_page = False

    # Match access type: READ of size 8 / WRITE of size 4
    access_match = re.search(r"(READ|WRITE) of size (\d+)", trace_text)
    if access_match:
        info["access_type"] = access_match.group(1)
        info["access_size"] = int(access_match.group(2))
        if is_null_page:
            info["exploitability"] = "LOW (Null Pointer Dereference / DoS)"
        elif info["access_type"] == "WRITE":
            info["exploitability"] = "CRITICAL (Controlled Write)"
        elif info["access_type"] == "READ":
            if normalize_exploitability_tier(info["exploitability"]) != "CRITICAL":
                info["exploitability"] = "HIGH (Out-of-Bounds Read / Info Leak)"
    elif is_null_page:
        info["exploitability"] = "LOW (Null Pointer Dereference / DoS)"

    info["exploitability_tier"] = normalize_exploitability_tier(info["exploitability"])

    # Extract primary crash stack trace frames: #0 0x... in func file:line
    frames = re.findall(r"#\d+\s+(0x[0-9a-fA-F]+)\s+in\s+([^\n\r]+)", trace_text)
    for addr, location in frames[:5]:
        info["stack_frames"].append(f"{addr} in {location.strip()}")

    return info

def generate_pov_reproducer(out_dir, binary_path, crash_input_path):
    import hashlib
    stem_tag = ""
    if crash_input_path:
        base = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(crash_input_path))[:32]
        h = hashlib.sha256(os.path.abspath(crash_input_path).encode("utf-8", errors="replace")).hexdigest()[:8]
        stem_tag = f"_{base}_{h}"
    pov_script = os.path.join(out_dir, f"reproduce_pov{stem_tag}.py")
    script_content = f"""#!/usr/bin/env python3
import subprocess
import sys

_MARKERS = ("AddressSanitizer", "MemorySanitizer", "ThreadSanitizer", "runtime error:", "FuzzerSecurityIssue", "DEADLYSIGNAL")

def _is_crash(res):
    stderr_out = (res.stderr or b"").decode("utf-8", errors="replace")
    stdout_out = (res.stdout or b"").decode("utf-8", errors="replace")
    combined = stderr_out + "\\n" + stdout_out
    crashed = any(m in combined for m in _MARKERS) or res.returncode < 0 or res.returncode >= 128
    if sys.platform == "win32" and (res.returncode & 0xC0000000) == 0xC0000000:
        crashed = True
    return crashed, combined

def main():
    binary = {repr(binary_path)}
    crash_input = {repr(crash_input_path)}

    cmd = [binary, crash_input]
    print(f"[*] Executing PoV reproducer: {{' '.join(cmd)}}")
    res = subprocess.run(cmd, capture_output=True, timeout=10)
    crashed, combined = _is_crash(res)
    if not crashed and res.returncode == 0:
        with open(crash_input, "rb") as cf:
            raw_bytes = cf.read()
        res = subprocess.run([binary], input=raw_bytes, capture_output=True, timeout=10)
        crashed, combined = _is_crash(res)

    if crashed:
        print("[+] VERIFIED: Crash reproduced successfully (Sanitizer/signal triggered)")
        print(combined[:500])
        sys.exit(0)
    print("[-] FAILED: Target did not trigger expected sanitizer/signal crash")
    sys.exit(1)

if __name__ == "__main__":
    main()
"""
    with open(pov_script, "w", encoding="utf-8") as f:
        f.write(script_content)
    return pov_script

def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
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
    elif not sys.stdin.isatty():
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
