#!/usr/bin/env python3
"""
patch_synthesizer.py - Autonomous Semantic Patch Synthesizer & Diff Engine
==========================================================================
Part of the ARTEX Dual-Use Cyber Reasoning System (DARPA AIxCC Standard).

Features:
  1. Fault Localization Parsing: Extracts file and line number from ASan stack
     frames (e.g. #0 0x... in func src/parser.c:42:10).
  2. Targeted Vulnerability Mitigation Patterns:
     - Buffer Overflows (heap/stack/global): Bounds checking and size clamping.
     - Use-After-Free / Double Free: Pointer nulling (ptr = NULL) and NULL checks.
     - Null Pointer Dereference: Guard clauses before dereference.
     - Out of Bounds: Index range assertions.
     - Format Strings: Format specifier hardening (printf("%s", buf)).
  3. Standard Unified Diff Generation: Produces clean .patch files via difflib.
  4. In-Place Application & Rollback: Safely applies or reverts patches on disk.
"""

import sys
import os
import re
import json
import difflib
import hashlib
import argparse

# ─── Vulnerability Mitigation Synthesis Patterns ─────────────────────────

def synthesize_patch_lines(original_lines, fault_line, vuln_class, context_hint=""):
    """
    Synthesizes modified source lines applying minimal, semantically sound fixes.
    fault_line is 1-indexed.
    """
    if fault_line < 1 or fault_line > len(original_lines):
        fault_line = min(max(1, fault_line), len(original_lines))

    idx = fault_line - 1
    target_line = original_lines[idx]
    indent = re.match(r"^\s*", target_line).group(0)

    vuln_lower = vuln_class.lower()
    patched = list(original_lines)

    # 1. Use-After-Free or Double-Free
    if "use-after-free" in vuln_lower or "uaf" in vuln_lower or "double-free" in vuln_lower:
        # Check if line contains free(...)
        free_match = re.search(r"free\s*\(\s*([a-zA-Z0-9_\->\.\*]+)\s*\)", target_line)
        if free_match:
            ptr_name = free_match.group(1).strip()
            # Replace free(ptr); with if (ptr) { free(ptr); ptr = NULL; }
            fix_code = (
                f"{indent}if ({ptr_name} != NULL) {{\n"
                f"{indent}    free({ptr_name});\n"
                f"{indent}    {ptr_name} = NULL;\n"
                f"{indent}}}\n"
            )
            patched[idx] = fix_code
        else:
            # Line is a dereference of dangling pointer; inject null check guard
            # Extract candidate pointer: ptr->field or *ptr
            ptr_match = re.search(r"([a-zA-Z0-9_]+)\s*->", target_line)
            ptr_name = ptr_match.group(1) if ptr_match else "ptr"
            guard = f"{indent}if ({ptr_name} == NULL) {{ return 0; }} /* ARTEX UAF Guard */\n"
            patched.insert(idx, guard)

    # 2. Buffer Overflows & Out-of-Bounds
    elif "buffer-overflow" in vuln_lower or "out-of-bounds" in vuln_lower or "overflow" in vuln_lower:
        # Check for memcpy, memmove, strcpy, strncpy, sprintf, snprintf
        cpy_match = re.search(r"(memcpy|memmove|strncpy)\s*\(\s*([^,]+),\s*([^,]+),\s*([^)]+)\)", target_line)
        if cpy_match:
            func = cpy_match.group(1)
            dst = cpy_match.group(2).strip()
            src = cpy_match.group(3).strip()
            size = cpy_match.group(4).strip()

            guard = (
                f"{indent}/* ARTEX Bounds Check: Validate size before {func} */\n"
                f"{indent}if ((size_t)({size}) > sizeof({dst}) && sizeof({dst}) > sizeof(void*)) {{\n"
                f"{indent}    return -1;\n"
                f"{indent}}}\n"
            )
            patched.insert(idx, guard)
        else:
            # Array index access: buf[idx] or *(buf + idx)
            arr_match = re.search(r"([a-zA-Z0-9_]+)\s*\[\s*([^\]]+)\s*\]", target_line)
            if arr_match:
                arr = arr_match.group(1).strip()
                index_var = arr_match.group(2).strip()
                guard = (
                    f"{indent}/* ARTEX Index Range Check: {arr}[{index_var}] */\n"
                    f"{indent}if ((size_t)({index_var}) >= sizeof({arr})/sizeof({arr}[0]) && sizeof({arr}) > sizeof(void*)) {{\n"
                    f"{indent}    return -1;\n"
                    f"{indent}}}\n"
                )
                patched.insert(idx, guard)
            else:
                # Generic bounds assertion guard
                guard = f"{indent}if (Size <= 0 || Size > 4096) {{ return 0; }} /* ARTEX Bounds Guard */\n"
                patched.insert(idx, guard)

    # 3. Format String Vulnerabilities
    elif "format" in vuln_lower:
        # Replace printf(buf) with printf("%s", buf)
        new_line = re.sub(r"printf\s*\(\s*([^,\)]+)\s*\)", r'printf("%s", \1)', target_line)
        patched[idx] = new_line

    # 4. Null Pointer Dereference / SEGV
    elif "segv" in vuln_lower or "null" in vuln_lower:
        ptr_match = re.search(r"([a-zA-Z0-9_]+)\s*->", target_line)
        ptr_name = ptr_match.group(1) if ptr_match else "ptr"
        guard = f"{indent}if ({ptr_name} == NULL) {{ return 0; }} /* ARTEX Null Dereference Guard */\n"
        patched.insert(idx, guard)

    # 5. Generic / Unclassified Fallback
    else:
        guard = f"{indent}/* ARTEX General Remediation Safety Guard */\n{indent}if (!Data || Size == 0) {{ return 0; }}\n"
        patched.insert(idx, guard)

    return patched

# ─── Unified Diff Generator ──────────────────────────────────────────────

def generate_unified_diff(original_file, original_lines, patched_lines):
    """Generates standard unified diff formatted string."""
    orig_text = "".join(original_lines)
    patched_text = "".join(patched_lines)
    clean_orig = [l.rstrip("\r") + "\n" for l in orig_text.splitlines()]
    clean_patched = [l.rstrip("\r") + "\n" for l in patched_text.splitlines()]
    diff = difflib.unified_diff(
        clean_orig,
        clean_patched,
        fromfile=f"a/{original_file}",
        tofile=f"b/{original_file}",
    )
    return "".join(diff)

# ─── File Utilities ───────────────────────────────────────────────────────

def hash_content(lines):
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()

def extract_fault_from_trace(trace_text):
    """Extracts faulting file and line from ASan trace."""
    match = re.search(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s]+)\s+([a-zA-Z0-9_\-\./\\]+):(\d+)", trace_text)
    if match:
        return match.group(2), int(match.group(3))
    return None, None

# ─── Main CLI ─────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Autonomous Semantic Patch Synthesizer & Unified Diff Engine")
    parser.add_argument("--source-file", required=True, help="Path to original source file")
    parser.add_argument("--line", type=int, default=0, help="Fault line number (1-indexed)")
    parser.add_argument("--vuln-class", default="heap-buffer-overflow", help="Vulnerability classification")
    parser.add_argument("--trace-file", default="", help="Optional ASan crash trace file for fault localization")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Directory to save generated patch")
    parser.add_argument("--apply", action="store_true", help="Apply the patch directly to the source file")
    parser.add_argument("--rollback", action="store_true", help="Rollback previously applied patch using .orig backup")

    args = parser.parse_args()

    if not os.path.isfile(args.source_file):
        print(json.dumps({"status": "error", "message": f"Source file not found: {args.source_file}"}))
        sys.exit(1)

    backup_file = args.source_file + ".orig"

    # Handle Rollback
    if args.rollback:
        if os.path.isfile(backup_file):
            with open(backup_file, "r", encoding="utf-8", errors="replace", newline="") as f:
                orig_data = f.read()
            with open(args.source_file, "w", encoding="utf-8", newline="") as f:
                f.write(orig_data)
            os.remove(backup_file)
            print(json.dumps({"status": "success", "action": "rollback", "file": args.source_file}))
            return
        else:
            print(json.dumps({"status": "error", "message": f"Backup file not found for rollback: {backup_file}"}))
            sys.exit(1)

    # Read original source lines preserving exact line endings
    with open(args.source_file, "r", encoding="utf-8", errors="replace", newline="") as f:
        original_lines = f.readlines()

    # Fault line resolution
    fault_line = args.line
    if fault_line <= 0 and args.trace_file and os.path.isfile(args.trace_file):
        with open(args.trace_file, "r", encoding="utf-8", errors="replace") as f:
            trace_content = f.read()
        _, detected_line = extract_fault_from_trace(trace_content)
        if detected_line:
            fault_line = detected_line

    if fault_line <= 0:
        fault_line = len(original_lines) // 2 or 1

    # Synthesize patch lines
    patched_lines = synthesize_patch_lines(original_lines, fault_line, args.vuln_class)

    # Generate unified diff
    unified_diff = generate_unified_diff(args.source_file, original_lines, patched_lines)

    # Output directory & patch file
    os.makedirs(args.out_dir, exist_ok=True)
    base_name = os.path.basename(args.source_file)
    patch_filename = f"remediation_{base_name}.patch"
    patch_path = os.path.join(args.out_dir, patch_filename)

    with open(patch_path, "w", encoding="utf-8") as f:
        f.write(unified_diff)

    # Apply patch if requested preserving exact line endings
    if args.apply:
        # Create .orig backup
        with open(backup_file, "w", encoding="utf-8", newline="") as f:
            f.writelines(original_lines)
        # Write patched source
        with open(args.source_file, "w", encoding="utf-8", newline="") as f:
            f.writelines(patched_lines)

    output = {
        "status": "success",
        "source_file": os.path.abspath(args.source_file),
        "patch_file": os.path.abspath(patch_path),
        "unified_diff": unified_diff,
        "original_hash": hash_content(original_lines),
        "patched_hash": hash_content(patched_lines),
        "fault_line": fault_line,
        "vuln_class": args.vuln_class,
        "applied": args.apply
    }
    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    main()
