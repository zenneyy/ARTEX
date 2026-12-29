#!/usr/bin/env python3
"""
trace_normalizer.py - Industrial AddressSanitizer/UBSan/MSan Trace Normalizer
=============================================================================
Part of the ARTEX Cyber Reasoning System (Team 42 FuzzingBrain Benchmark).

Features:
  1. Strips non-deterministic pointer addresses (0x7fff5fbff840 -> <ADDR>).
  2. Strips relative instruction offset drift (+0x2a -> <OFFSET>).
  3. Filters compiler thunk routines (_start, __libc_start_main, clone).
  4. Filters sanitizer and runtime allocator frames (__asan_*, __sanitizer_*, malloc, free).
  5. Normalizes file paths to canonical source anchors (e.g. src/parser.c:42).
  6. Extracts primary crash stack, allocation stack, and deallocation stack.
  7. Calculates deterministic SHA-256 canonical crash signatures for deduplication.
"""

import sys
import os
import re
import json
import hashlib
import argparse
from typing import List, Dict, Any, Optional, Tuple

CRASH_TYPE_MAP = {
    "heap-use-after-free": ("MEMORY_CORRUPTION", "Use-After-Free (UAF)", "CRITICAL"),
    "heap-buffer-overflow": ("MEMORY_CORRUPTION", "Heap Buffer Overflow", "HIGH"),
    "stack-buffer-overflow": ("MEMORY_CORRUPTION", "Stack Buffer Overflow", "HIGH"),
    "global-buffer-overflow": ("MEMORY_CORRUPTION", "Global Buffer Overflow", "HIGH"),
    "stack-use-after-scope": ("MEMORY_CORRUPTION", "Stack Use-After-Scope", "MEDIUM"),
    "initialization-order-fiasco": ("MEMORY_CORRUPTION", "Initialization Order Fiasco", "LOW"),
    "stack-overflow": ("RESOURCE_EXHAUSTION", "Stack Overflow / Exhaustion", "LOW"),
    "double-free": ("MEMORY_CORRUPTION", "Double Free", "CRITICAL"),
    "bad-free": ("MEMORY_CORRUPTION", "Bad / Invalid Free", "HIGH"),
    "SEGV": ("MEMORY_CORRUPTION", "Segmentation Fault", "MEDIUM"),
    "out-of-bounds": ("ARBITRARY_READ", "Out of Bounds Access", "HIGH"),
    "integer-overflow": ("INTEGER_CORRUPTION", "Signed/Unsigned Integer Overflow", "MEDIUM"),
    "shift-out-of-bounds": ("UNDEFINED_BEHAVIOR", "Bit Shift Out of Bounds", "LOW"),
    "null-dereference": ("NULL_POINTER", "Null Pointer Dereference", "LOW"),
    "deadlock": ("CONCURRENCY", "Thread Deadlock", "LOW"),
    "data-race": ("CONCURRENCY", "Data Race", "HIGH"),
}

IGNORED_FRAME_PATTERNS = [
    r"^__asan",
    r"^__sanitizer",
    r"^__interceptor",
    r"^__ubsan",
    r"^__msan",
    r"^__tsan",
    r"^malloc$",
    r"^free$",
    r"^calloc$",
    r"^realloc$",
    r"^__libc_malloc",
    r"^__libc_free",
    r"^__GI___libc_free",
    r"^_start$",
    r"^__libc_start_main",
    r"^clone$",
    r"^start_thread$",
    r"^fuzzer::",
]


def is_ignored_frame(func_name: str) -> bool:
    """Checks if a function symbol is a sanitizer internal or libc wrapper."""
    for pattern in IGNORED_FRAME_PATTERNS:
        if re.search(pattern, func_name):
            return True
    return False


def _split_path_line_col(raw_loc: str) -> Tuple[str, List[str]]:
    """Split file:line[:col] from the right while preserving Windows drive colons (e.g. C:\\src\\a.c:12:4)."""
    clean = raw_loc.strip()
    m = re.match(r"^(.*?):(\d+):(\d+)$", clean)
    if m:
        return m.group(1), [m.group(2), m.group(3)]
    m = re.match(r"^(.*?):(\d+)$", clean)
    if m:
        return m.group(1), [m.group(2)]
    return clean, []


def normalize_source_path(raw_path: str) -> str:
    """Normalizes build/container absolute paths (POSIX or Windows) to a clean relative source anchor."""
    base_file, line_col = _split_path_line_col(raw_path)

    # Strip common build directory prefixes on POSIX and Windows
    base_file = re.sub(r"^(?:[A-Za-z]:)?[/\\](?:tmp|build|app)[/\\][^/\\]+[/\\]", "", base_file)
    base_file = re.sub(r"^(?:[A-Za-z]:)?[/\\]workspace[/\\]", "", base_file)
    base_file = base_file.replace("\\", "/")
    # Collapse redundant ./ or // without losing drive letters
    base_file = re.sub(r"/+", "/", base_file).lstrip("./") if not re.match(r"^[A-Za-z]:/", base_file) else re.sub(r"/+", "/", base_file)

    if line_col:
        return f"{base_file}:{':'.join(line_col)}"
    return base_file


def parse_frames(section_text: str) -> List[Dict[str, Any]]:
    """
    Parses stack frames in the format:
    #0 0x555555556214 in parse_header /workspace/src/parser.c:42:10
    #1 0x7ff61234abcd in Ns::Cls::run(int, char*) C:\\src\\app.cpp:88
    """
    frames = []
    frame_re = re.compile(
        r"^#(\d+)\s+0x[0-9a-fA-F]+\s+"
        r"(?:in\s+(.+?))?"
        r"(?:\s+(?:\(([^)]+)\)|((?:[A-Za-z]:[/\\]|/|~|\.)[^\s]+|[^\s:]+\.[A-Za-z0-9_+]+(?::\d+(?::\d+)?)?)))?\s*$"
    )

    for line in section_text.splitlines():
        line_clean = line.strip()
        if not line_clean.startswith("#"):
            continue

        m = frame_re.match(line_clean)
        if not m:
            continue

        raw_idx = int(m.group(1))
        func = (m.group(2) or "unknown").strip()
        loc = (m.group(4) or m.group(3) or "").strip()

        if is_ignored_frame(func):
            continue

        norm_file = ""
        line_num = 0
        if loc:
            norm_loc = normalize_source_path(loc)
            base_part, line_col = _split_path_line_col(norm_loc)
            norm_file = base_part
            if line_col and line_col[0].isdigit():
                line_num = int(line_col[0])
        else:
            norm_file = func

        frames.append({
            "index": len(frames),
            "original_index": raw_idx,
            "function": func,
            "file": norm_file,
            "line": line_num,
            "raw_location": loc
        })

    return frames


def extract_trace_sections(trace_text: str) -> Tuple[str, str, str]:
    """
    Splits an ASan trace into:
    (primary_crash_section, allocation_section, deallocation_section)
    """
    primary = trace_text
    alloc = ""
    free = ""

    # Check for freed by thread
    freed_split = re.split(r"freed by thread T\d+ here:", trace_text, maxsplit=1)
    if len(freed_split) > 1:
        primary = freed_split[0]
        remainder = freed_split[1]
        alloc_split = re.split(r"previously allocated by thread T\d+ here:", remainder, maxsplit=1)
        free = alloc_split[0]
        if len(alloc_split) > 1:
            alloc = alloc_split[1]
    else:
        # Check for previously allocated by thread
        alloc_split = re.split(r"previously allocated by thread T\d+ here:", trace_text, maxsplit=1)
        if len(alloc_split) > 1:
            primary = alloc_split[0]
            alloc = alloc_split[1]

    return primary, alloc, free


def normalize_exploitability_tier(raw: str) -> str:
    """Extract canonical exploitability tier (CRITICAL, EXPLOITABLE, HIGH, MEDIUM, LOW, UNKNOWN)."""
    up = (raw or "").strip().upper()
    if not up:
        return "UNKNOWN"
    for tier in ("CRITICAL", "EXPLOITABLE", "HIGH", "MEDIUM", "LOW"):
        if up == tier or up.startswith(tier + " ") or up.startswith(tier + "(") or up.startswith(tier + ":"):
            return tier
    return "UNKNOWN"


def normalize_trace(trace_text: str) -> Dict[str, Any]:
    """
    Performs full industrial trace normalization on raw ASan/UBSan stderr.
    """
    info = {
        "is_sanitizer": False,
        "crash_type": "UNKNOWN",
        "primitive_class": "MEMORY_CORRUPTION",
        "description": "Unclassified Crash",
        "fault_address": "",
        "address_class": "unknown",
        "access_type": "UNKNOWN",
        "access_size": 0,
        "exploitability": "UNKNOWN",
        "exploitability_tier": "UNKNOWN",
        "primary_stack": [],
        "alloc_stack": [],
        "free_stack": [],
        "fault_site": "",
        "canonical_signature": ""
    }

    if not trace_text:
        return info

    # 1. Detect Sanitizer Header (ASan / MSan / TSan / UBSan / Jazzer / DEADLYSIGNAL)
    asan_match = re.search(
        r"ERROR:\s*AddressSanitizer:\s*(?:attempting\s+)?([\w\-]+)(?:\s+on\s+(?:(?:unknown\s+)?address\s+)?(0x[0-9a-fA-F]+))?",
        trace_text,
    )
    msan_match = re.search(r"WARNING: MemorySanitizer:\s*([\w\-]+)", trace_text)
    tsan_match = re.search(r"WARNING: ThreadSanitizer:\s*([\w\- ]+)", trace_text)
    ubsan_match = re.search(r"runtime error:\s*([^\r\n]+)", trace_text)
    jazzer_match = re.search(r"== Java Exception:\s*com\.code_intelligence\.jazzer\.api\.(FuzzerSecurityIssue\w+):\s*([^\r\n]+)", trace_text)
    segv_match = re.search(r"(?:AddressSanitizer|MemorySanitizer|libFuzzer): (?:DEADLYSIGNAL|deadly signal).*?(SEGV|SIGSEGV|SIGBUS|SIGFPE|SIGABRT)?", trace_text, re.S)

    if asan_match:
        info["is_sanitizer"] = True
        raw_type = asan_match.group(1).strip()
        info["crash_type"] = raw_type
        info["fault_address"] = (asan_match.group(2) or "").strip()
    elif msan_match:
        info["is_sanitizer"] = True
        info["crash_type"] = "msan-" + msan_match.group(1).strip()
        info["primitive_class"] = "INFO_LEAK"
        info["description"] = f"MemorySanitizer: {msan_match.group(1).strip()}"
        info["exploitability"] = "HIGH (Uninitialized Memory Use / Oracle)"
    elif tsan_match:
        info["is_sanitizer"] = True
        info["crash_type"] = tsan_match.group(1).strip().lower().replace(" ", "-")
        info["primitive_class"] = "CONCURRENCY"
        info["description"] = f"ThreadSanitizer: {tsan_match.group(1).strip()}"
        info["exploitability"] = "HIGH (Data Race / Concurrency)"
    elif ubsan_match:
        info["is_sanitizer"] = True
        info["crash_type"] = "undefined-behavior"
        info["description"] = ubsan_match.group(1).strip()
        info["primitive_class"] = "INTEGER_CORRUPTION"
        info["exploitability"] = "HIGH (Undefined Behavior / Signed Overflow)"
    elif jazzer_match:
        info["is_sanitizer"] = True
        info["crash_type"] = jazzer_match.group(1).strip()
        info["description"] = jazzer_match.group(2).strip()
        info["primitive_class"] = "CODE_EXECUTION"
        info["exploitability"] = "CRITICAL (JVM Security Sanitizer Hit)"
    elif segv_match:
        info["is_sanitizer"] = True
        info["crash_type"] = (segv_match.group(1) or "SEGV").strip()
    elif "AddressSanitizer" in trace_text or "MemorySanitizer" in trace_text or "ThreadSanitizer" in trace_text or "Sanitizer" in trace_text:
        info["is_sanitizer"] = True
        info["crash_type"] = "sanitizer-generic"

    # Map crash type to metadata
    for k, (p_class, desc, expl) in CRASH_TYPE_MAP.items():
        if k in info["crash_type"].lower():
            info["primitive_class"] = p_class
            info["description"] = desc
            info["exploitability"] = expl
            break

    # 2. Categorize Fault Address
    if info["fault_address"]:
        try:
            addr_int = int(info["fault_address"], 16)
            if addr_int < 0x1000:
                info["address_class"] = "null-page"
                info["exploitability"] = "LOW (Null Pointer Dereference / DoS)"
            elif 0x700000000000 <= addr_int <= 0x7fffffffffff:
                info["address_class"] = "stack-or-mmap"
            elif addr_int >= 0x000060000000:
                info["address_class"] = "heap-chunk"
            else:
                info["address_class"] = "low-memory"
        except ValueError:
            info["address_class"] = "invalid"

    # 3. Detect Access Type & Access Size
    access_m = re.search(r"(READ|WRITE) of size (\d+)", trace_text)
    if access_m:
        info["access_type"] = access_m.group(1)
        info["access_size"] = int(access_m.group(2))
        if info["access_type"] == "WRITE" and info["address_class"] != "null-page":
            info["exploitability"] = "CRITICAL (Controlled Write)"
        elif info["access_type"] == "READ" and info["address_class"] != "null-page":
            if normalize_exploitability_tier(info["exploitability"]) != "CRITICAL":
                info["exploitability"] = "HIGH (Arbitrary/Out-of-Bounds Read)"

    info["exploitability_tier"] = normalize_exploitability_tier(info["exploitability"])

    # 4. Extract Stacks
    primary_sec, alloc_sec, free_sec = extract_trace_sections(trace_text)
    info["primary_stack"] = parse_frames(primary_sec)
    if alloc_sec:
        info["alloc_stack"] = parse_frames(alloc_sec)
    if free_sec:
        info["free_stack"] = parse_frames(free_sec)

    # 5. Fault Site Anchor (first non-ignored primary frame)
    if info["primary_stack"]:
        top = info["primary_stack"][0]
        info["fault_site"] = f"{top['file']}:{top['line']} in {top['function']}"

    # 6. Compute Canonical Signature
    # Based on: CrashType + AccessType + Top3Frames + TopAllocFrame
    top_frames_sig = []
    for f in info["primary_stack"][:3]:
        # Normalize: function@file:line
        top_frames_sig.append(f"{f['function']}@{f['file']}:{f['line']}")

    alloc_sig = ""
    if info["alloc_stack"]:
        af = info["alloc_stack"][0]
        alloc_sig = f"{af['function']}@{af['file']}:{af['line']}"

    canonical_key = f"{info['crash_type']}|{info['access_type']}|{';'.join(top_frames_sig)}|{alloc_sig}"
    sig_hash = hashlib.sha256(canonical_key.encode("utf-8")).hexdigest()
    info["canonical_signature"] = f"crash_sig_{sig_hash[:16]}"

    return info


def main():
    parser = argparse.ArgumentParser(description="ARTEX AddressSanitizer Trace Normalizer")
    parser.add_argument("--trace-file", help="Path to file containing raw ASan stderr dump")
    parser.add_argument("--json", action="store_true", default=True, help="Emit output as JSON")
    args = parser.parse_args()

    trace_text = ""
    if args.trace_file and os.path.isfile(args.trace_file):
        with open(args.trace_file, "r", encoding="utf-8", errors="replace") as f:
            trace_text = f.read()
    else:
        trace_text = sys.stdin.read()

    normalized = normalize_trace(trace_text)
    print(json.dumps(normalized, indent=2))


if __name__ == "__main__":
    main()
