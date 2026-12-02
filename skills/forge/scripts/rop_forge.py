#!/usr/bin/env python3
"""
rop_forge.py - ROP Gadget Finder & De Bruijn Cyclic Pattern Solver
Discovers essential ROP gadgets and computes exact stack overwrite offsets.
"""

import sys
import os
import re
import json
import argparse
import struct

def generate_cyclic_pattern(length=1024):
    """Generates a De Bruijn cyclic sequence for exact offset determination."""
    pattern = bytearray()
    for a in range(ord('A'), ord('Z') + 1):
        for b in range(ord('a'), ord('z') + 1):
            for c in range(ord('0'), ord('9') + 1):
                if len(pattern) >= length:
                    return bytes(pattern[:length])
                pattern.extend([a, b, c])
    return bytes(pattern[:length])

def find_cyclic_offset(needle, length=4096):
    """Finds the offset of a 4-byte or 8-byte needle within a cyclic pattern."""
    pattern = generate_cyclic_pattern(length)
    if isinstance(needle, str):
        if needle.startswith("0x") or needle.startswith("0X"):
            # Hex address e.g. 0x61616162 -> reverse endianness for little-endian memory
            try:
                val = int(needle, 16)
                if val > 0xffffffff:
                    needle_bytes = struct.pack("<Q", val)
                else:
                    needle_bytes = struct.pack("<I", val)
            except ValueError:
                return -1
        else:
            needle_bytes = needle.encode("utf-8")
    elif isinstance(needle, bytes):
        needle_bytes = needle
    else:
        return -1

    idx = pattern.find(needle_bytes)
    return idx

def scan_rop_gadgets(binary_path):
    """Scans binary executable for standard ROP gadget patterns."""
    if not os.path.isfile(binary_path):
        return []

    try:
        with open(binary_path, "rb") as f:
            data = f.read()
    except Exception:
        return []

    gadgets = []

    # Common x86_64 ROP Opcode byte sequences:
    # 5f c3 -> pop rdi; ret
    # 5e c3 -> pop rsi; ret
    # 5a c3 -> pop rdx; ret
    # 58 c3 -> pop rax; ret
    # 0f 05 -> syscall
    # cd 80 -> int 0x80
    # c3    -> ret
    patterns = [
        (b"\x5f\xc3", "pop rdi; ret", "ARG1_CONTROL"),
        (b"\x5e\xc3", "pop rsi; ret", "ARG2_CONTROL"),
        (b"\x5a\xc3", "pop rdx; ret", "ARG3_CONTROL"),
        (b"\x58\xc3", "pop rax; ret", "RAX_CONTROL"),
        (b"\x0f\x05", "syscall", "SYSCALL"),
        (b"\xcd\x80", "int 0x80", "INT80"),
        (b"\xc3", "ret", "ALIGNMENT_RET")
    ]

    for pat, desc, cap in patterns:
        for m in re.finditer(re.escape(pat), data):
            offset = m.start()
            gadgets.append({
                "offset": f"0x{offset:x}",
                "description": desc,
                "capability": cap,
                "bytes": pat.hex()
            })
            if len(gadgets) >= 20: # Cap to highest-signal gadgets
                break

    return gadgets

def main():
    parser = argparse.ArgumentParser(description="ROP Gadget & Cyclic Offset Solver")
    parser.add_argument("--binary", help="Target binary to scan for ROP gadgets")
    parser.add_argument("--pattern-len", type=int, help="Generate cyclic pattern of given length")
    parser.add_argument("--find-offset", help="Hex address or string needle to find in cyclic pattern")

    args = parser.parse_args()

    result = {"status": "success"}

    if args.pattern_len:
        pat = generate_cyclic_pattern(args.pattern_len)
        result["cyclic_pattern"] = pat.decode("latin1", errors="replace")
        result["pattern_length"] = len(pat)

    if args.find_offset:
        offset = find_cyclic_offset(args.find_offset)
        result["needle"] = args.find_offset
        result["offset"] = offset
        result["found"] = offset != -1

    if args.binary:
        gadgets = scan_rop_gadgets(args.binary)
        result["binary"] = os.path.abspath(args.binary)
        result["gadget_count"] = len(gadgets)
        result["gadgets"] = gadgets

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
