#!/usr/bin/env python3
"""
binary_dissector.py - Autonomous Binary Disassembly & Fault Instruction Analyzer
Analyzes basic blocks around crash and target addresses using Capstone,
extracts branch operands, register dependencies, and identifies memory access primitives.
"""

import os
import sys
import json
import argparse
from pathlib import Path

def disassemble_with_capstone(binary_path: str, target_addr: int, window: int = 10) -> list:
    """Disassembles instructions using Capstone engine."""
    try:
        import capstone
    except ImportError:
        return []

    try:
        with open(binary_path, "rb") as f:
            data = f.read()
    except Exception:
        return []

    # Detect architecture (default x86_64)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    # Attempt to locate file offset for target_addr
    # For ELF binaries, standard load base is 0x400000 or 0x100000
    # If target_addr is an offset within file:
    offset = target_addr
    if target_addr > len(data):
        # Heuristic base stripping for standard ELF PIE/non-PIE
        for base in [0x400000, 0x100000000, 0x1000, 0x0]:
            if target_addr >= base and (target_addr - base) < len(data):
                offset = target_addr - base
                break

    start_offset = max(0, offset - (window * 4))
    chunk_len = min(len(data) - start_offset, window * 12)
    chunk = data[start_offset:start_offset + chunk_len]

    instructions = []
    current_addr = target_addr - (offset - start_offset)

    for insn in md.disasm(chunk, current_addr):
        is_target = (insn.address == target_addr)
        
        # Categorize instruction
        mnemonic = insn.mnemonic.lower()
        is_write = False
        is_read = False
        is_branch = mnemonic.startswith('j') or mnemonic in ['call', 'ret']
        
        if mnemonic.startswith('mov') or mnemonic.startswith('add') or mnemonic.startswith('sub'):
            if '[' in insn.op_str:
                if insn.op_str.strip().startswith('['):
                    is_write = True
                else:
                    is_read = True

        instructions.append({
            "address": hex(insn.address),
            "address_int": insn.address,
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "bytes": insn.bytes.hex(),
            "is_target": is_target,
            "is_branch": is_branch,
            "is_write": is_write,
            "is_read": is_read
        })

    return instructions

def extract_branch_targets(instructions: list, target_addr: int) -> dict:
    """Finds branch target and fallthrough addresses around target_addr."""
    find_addr = None
    avoid_addrs = []

    for i, insn in enumerate(instructions):
        if insn["is_branch"] and insn["mnemonic"].startswith('j'):
            target_str = insn["op_str"].strip()
            if target_str.startswith("0x"):
                try:
                    jmp_target = int(target_str, 16)
                    # Next instruction address is fallthrough
                    fallthrough = instructions[i + 1]["address_int"] if i + 1 < len(instructions) else None

                    if insn["is_target"]:
                        find_addr = hex(jmp_target)
                        if fallthrough:
                            avoid_addrs.append(hex(fallthrough))
                    elif not find_addr:
                        find_addr = hex(jmp_target)
                        if fallthrough:
                            avoid_addrs.append(hex(fallthrough))
                except Exception:
                    pass

    return {
        "recommended_find_addr": find_addr or hex(target_addr),
        "recommended_avoid_addrs": avoid_addrs
    }

def main():
    parser = argparse.ArgumentParser(description="Autonomous Binary Disassembly & Fault Analyzer")
    parser.add_argument("--binary", required=True, help="Path to target executable")
    parser.add_argument("--address", required=True, help="Target or crash address in hex (e.g. 0x401234)")
    parser.add_argument("--window", type=int, default=8, help="Instruction window count")
    parser.add_argument("--out-json", help="Optional output JSON path")

    args = parser.parse_args()

    target_addr = int(args.address, 16) if args.address.startswith("0x") else int(args.address)
    insns = disassemble_with_capstone(args.binary, target_addr, args.window)
    branch_info = extract_branch_targets(insns, target_addr)

    result = {
        "status": "success",
        "binary": os.path.abspath(args.binary),
        "target_address": hex(target_addr),
        "instructions_count": len(insns),
        "instructions": insns,
        "concolic_targets": branch_info
    }

    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
