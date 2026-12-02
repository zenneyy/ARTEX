#!/usr/bin/env python3
"""
cmp_directed_mutator.py - Comparison-Directed (CMP) Fuzzing Mutator
Parses Clang trace-cmp comparison operand logs (__sanitizer_cov_trace_cmp*) and
surgically patches seed offsets to satisfy branch conditions and magic byte guards
in 1 mutation step rather than O(256^N) random bit flips.
"""

import os
import sys
import re
import json
import struct
import argparse
from pathlib import Path

# Match trace-cmp log patterns:
# [CMP32] arg1=0x41414141 arg2=0x504b0304 (size=4)
# [STRCMP] s1='ABCD' s2='RIFF'
CMP_PATTERN = re.compile(
    r'\[(?P<type>CMP(?:8|16|32|64)|STRCMP|MEMCMP)\]\s+'
    r'(?:arg1=(?P<arg1>0x[0-9a-fA-F]+)\s+arg2=(?P<arg2>0x[0-9a-fA-F]+)|s1=[\'"](?P<s1>[^\'"]*)[\'"]\s+s2=[\'"](?P<s2>[^\'"]*)[\'"])'
)

class CMPDirectedMutator:
    """
    Mutates seeds directly using comparison operands.
    """

    def __init__(self, seed_path: str, out_dir: str):
        self.seed_path = os.path.abspath(seed_path)
        self.out_dir = os.path.abspath(out_dir)
        os.makedirs(self.out_dir, exist_ok=True)
        self.seed_data = b""
        if os.path.exists(self.seed_path):
            with open(self.seed_path, "rb") as f:
                self.seed_data = f.read()

    def mutate_from_comparisons(self, comparisons: list) -> list:
        """
        Takes a list of comparison dicts:
        [{"type": "CMP32", "val": 0x504b0304, "size": 4}, {"type": "STRCMP", "val": "RIFF"}]
        and produces cracked mutated seeds.
        """
        mutated_files = []
        if not self.seed_data:
            # Create a 64-byte blank seed if empty
            self.seed_data = b"\x00" * 64

        for idx, cmp_item in enumerate(comparisons):
            target_bytes_list = self._extract_target_bytes(cmp_item)
            for b_idx, target_bytes in enumerate(target_bytes_list):
                if not target_bytes:
                    continue

                # Strategy 1: Prefix replacement (common for file headers/magic values)
                mut_prefix = bytearray(self.seed_data)
                target_len = len(target_bytes)
                if len(mut_prefix) < target_len:
                    mut_prefix.extend(b"\x00" * (target_len - len(mut_prefix)))
                mut_prefix[:target_len] = target_bytes

                out_name = f"cmp_mut_pfx_{idx}_{b_idx}.bin"
                out_path = os.path.join(self.out_dir, out_name)
                with open(out_path, "wb") as f:
                    f.write(mut_prefix)
                mutated_files.append({
                    "file": out_path,
                    "strategy": "PREFIX_REPLACEMENT",
                    "target_bytes_hex": target_bytes.hex(),
                    "offset": 0
                })

                # Strategy 2: Sliding offset replacement if seed has room
                if len(self.seed_data) >= target_len + 4:
                    for offset in [4, 8, 12, 16]:
                        if offset + target_len <= len(self.seed_data):
                            mut_mid = bytearray(self.seed_data)
                            mut_mid[offset:offset+target_len] = target_bytes
                            out_mid_name = f"cmp_mut_off{offset}_{idx}_{b_idx}.bin"
                            out_mid_path = os.path.join(self.out_dir, out_mid_name)
                            with open(out_mid_path, "wb") as f:
                                f.write(mut_mid)
                            mutated_files.append({
                                "file": out_mid_path,
                                "strategy": f"OFFSET_{offset}_REPLACEMENT",
                                "target_bytes_hex": target_bytes.hex(),
                                "offset": offset
                            })

        return mutated_files

    def _extract_target_bytes(self, cmp_item: dict) -> list:
        """Converts integer or string comparison into both endian byte sequences."""
        val = cmp_item.get("val")
        c_type = cmp_item.get("type", "CMP32")

        if isinstance(val, str):
            # String / ASCII comparison
            return [val.encode("utf-8")]

        if isinstance(val, int):
            size = cmp_item.get("size", 4)
            if "8" in c_type or size == 1:
                return [struct.pack("<B", val & 0xFF)]
            elif "16" in c_type or size == 2:
                return [struct.pack("<H", val & 0xFFFF), struct.pack(">H", val & 0xFFFF)]
            elif "32" in c_type or size == 4:
                return [struct.pack("<I", val & 0xFFFFFFFF), struct.pack(">I", val & 0xFFFFFFFF)]
            elif "64" in c_type or size == 8:
                return [struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF), struct.pack(">Q", val & 0xFFFFFFFFFFFFFFFF)]

        return []

    def parse_trace_log_and_mutate(self, log_path: str) -> list:
        """Parses a trace-cmp log file and generates mutated seeds."""
        if not os.path.exists(log_path):
            return []

        comparisons = []
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    match = CMP_PATTERN.search(line)
                    if match:
                        c_type = match.group('type')
                        if match.group('arg2'):
                            arg2_val = int(match.group('arg2'), 16)
                            size = 4
                            if "8" in c_type:
                                size = 1
                            elif "16" in c_type:
                                size = 2
                            elif "64" in c_type:
                                size = 8
                            comparisons.append({"type": c_type, "val": arg2_val, "size": size})
                        elif match.group('s2'):
                            comparisons.append({"type": "STRCMP", "val": match.group('s2')})
        except Exception:
            pass

        return self.mutate_from_comparisons(comparisons)

def main():
    parser = argparse.ArgumentParser(description="Comparison-Directed (CMP) Fuzzing Mutator")
    parser.add_argument("--seed", required=True, help="Input seed file to mutate")
    parser.add_argument("--out-dir", required=True, help="Output directory for mutated seeds")
    parser.add_argument("--trace-log", help="Path to trace-cmp log file")
    parser.add_argument("--cmp-spec", help="Raw JSON string of comparison specs (e.g. [{'type':'CMP32','val':1347093252}])")
    parser.add_argument("--out-json", help="Path to write output JSON")

    args = parser.parse_args()

    mutator = CMPDirectedMutator(args.seed, args.out_dir)

    mutations = []
    if args.trace_log:
        mutations = mutator.parse_trace_log_and_mutate(args.trace_log)
    elif args.cmp_spec:
        try:
            cmps = json.loads(args.cmp_spec)
            mutations = mutator.mutate_from_comparisons(cmps)
        except Exception as e:
            sys.stderr.write(f"Failed to parse cmp-spec: {e}\n")
            sys.exit(1)
    else:
        # Default probe comparison: standard magic headers (RIFF, PK, PNG, ELF)
        default_cmps = [
            {"type": "STRCMP", "val": "RIFF"},
            {"type": "CMP32", "val": 0x504B0304, "size": 4},
            {"type": "CMP32", "val": 0x464C457F, "size": 4}  # ELF magic "\x7FELF"
        ]
        mutations = mutator.mutate_from_comparisons(default_cmps)

    result = {
        "status": "success",
        "input_seed": args.seed,
        "out_dir": args.out_dir,
        "mutations_count": len(mutations),
        "mutations": mutations
    }

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
