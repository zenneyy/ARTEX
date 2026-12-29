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

# Match both bracketed and bare trace-cmp log formats:
# [CMP32] arg1=0x41414141 arg2=0x504b0304 (size=4)
# CMP32 41414141 504b0304
# [STRCMP] s1='ABCD' s2='RIFF' | STRCMP ABCD RIFF | MEMCMP ...
CMP_PATTERN = re.compile(
    r'(?:\[(?P<type>CMP(?:8|16|32|64)|STRCMP|MEMCMP)\]\s+'
    r'(?:arg1=(?P<arg1>(?:0x)?[0-9a-fA-F]+)\s+arg2=(?P<arg2>(?:0x)?[0-9a-fA-F]+)|s1=[\'"](?P<s1>[^\'"]*)[\'"]\s+s2=[\'"](?P<s2>[^\'"]*)[\'"]))'
    r'|(?:^(?P<btype>CMP(?:8|16|32|64))\s+(?P<barg1>(?:0x)?[0-9a-fA-F]+)\s+(?P<barg2>(?:0x)?[0-9a-fA-F]+)\s*$)'
    r'|(?:^(?P<stype>STRCMP|MEMCMP)\s+(?P<bs1>\S+)\s+(?P<bs2>\S+)\s*$)'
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

        seen_hashes = set()

        def _write_unique_mutation(fname: str, payload_bytes: bytes, strategy: str, target_bytes: bytes, offset: int):
            import hashlib
            digest = hashlib.sha256(payload_bytes).hexdigest()
            if digest in seen_hashes:
                return
            seen_hashes.add(digest)
            out_p = os.path.join(self.out_dir, fname)
            with open(out_p, "wb") as mf:
                mf.write(payload_bytes)
            mutated_files.append({
                "file": out_p,
                "strategy": strategy,
                "target_bytes_hex": target_bytes.hex(),
                "offset": offset,
            })

        for idx, cmp_item in enumerate(comparisons):
            target_bytes_list = self._extract_target_bytes(cmp_item)
            for b_idx, target_bytes in enumerate(target_bytes_list):
                if not target_bytes:
                    continue
                target_len = len(target_bytes)

                # Strategy 1: Exact observed operand (LHS) correlation inside seed bytes
                matched_offsets = set()
                for lhs_bytes in self._extract_lhs_bytes(cmp_item):
                    start = 0
                    while lhs_bytes and start <= len(self.seed_data) - len(lhs_bytes):
                        pos = self.seed_data.find(lhs_bytes, start)
                        if pos < 0:
                            break
                        matched_offsets.add(pos)
                        start = pos + 1

                for off in sorted(matched_offsets)[:8]:
                    mut_corr = bytearray(self.seed_data)
                    end = off + target_len
                    if end > len(mut_corr):
                        mut_corr.extend(b"\x00" * (end - len(mut_corr)))
                    mut_corr[off:end] = target_bytes
                    _write_unique_mutation(
                        f"cmp_mut_corr_{idx}_{b_idx}_{off}.bin",
                        bytes(mut_corr),
                        "CORRELATED_LHS_REPLACEMENT",
                        target_bytes,
                        off,
                    )

                # Strategy 2: Prefix replacement (file headers / magics) + length-prefixed framing
                mut_prefix = bytearray(self.seed_data)
                if len(mut_prefix) < target_len:
                    mut_prefix.extend(b"\x00" * (target_len - len(mut_prefix)))
                mut_prefix[:target_len] = target_bytes
                _write_unique_mutation(
                    f"cmp_mut_pfx_{idx}_{b_idx}.bin",
                    bytes(mut_prefix),
                    "PREFIX_REPLACEMENT",
                    target_bytes,
                    0,
                )

                # Length-prefixed packet frame variant (4-byte LE & BE headers)
                for endian_tag, hdr_bytes in (("len_le", struct.pack("<I", target_len)), ("len_be", struct.pack(">I", target_len))):
                    framed = hdr_bytes + target_bytes + self.seed_data[min(len(self.seed_data), 4 + target_len):]
                    _write_unique_mutation(
                        f"cmp_mut_{endian_tag}_{idx}_{b_idx}.bin",
                        bytes(framed),
                        f"FRAMED_{endian_tag.upper()}",
                        hdr_bytes + target_bytes,
                        0,
                    )

                # Strategy 3: Sliding structural scan across seed bytes
                scan_step = max(1, min(4, len(self.seed_data) // 8 or 1))
                cand_offsets = [off for off in range(1, max(1, len(self.seed_data) - target_len + 1), scan_step) if off not in matched_offsets][:12]
                for offset in cand_offsets:
                    mut_mid = bytearray(self.seed_data)
                    mut_mid[offset:offset + target_len] = target_bytes
                    _write_unique_mutation(
                        f"cmp_mut_off{offset}_{idx}_{b_idx}.bin",
                        bytes(mut_mid),
                        f"SLIDING_OFFSET_{offset}",
                        target_bytes,
                        offset,
                    )

        return mutated_files

    def _pack_numeric(self, val: int, c_type: str, size: int) -> list:
        if "8" in c_type or size == 1:
            return [struct.pack("<B", val & 0xFF)]
        if "16" in c_type or size == 2:
            return [struct.pack("<H", val & 0xFFFF), struct.pack(">H", val & 0xFFFF)]
        if "32" in c_type or size == 4:
            return [struct.pack("<I", val & 0xFFFFFFFF), struct.pack(">I", val & 0xFFFFFFFF)]
        if "64" in c_type or size == 8:
            return [struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF), struct.pack(">Q", val & 0xFFFFFFFFFFFFFFFF)]
        return []

    def _coerce_operand_bytes(self, val, c_type: str, size: int) -> list:
        if val is None:
            return []
        if isinstance(val, int):
            return self._pack_numeric(val, c_type, size)
        if isinstance(val, str):
            s = val.strip()
            if c_type.upper().startswith("CMP"):
                if re.fullmatch(r"0[xX][0-9a-fA-F]+", s):
                    return self._pack_numeric(int(s, 16), c_type, size)
                if re.fullmatch(r"-?\d+", s):
                    return self._pack_numeric(int(s, 10), c_type, size)
            return [val.encode("utf-8")]
        return []

    def _extract_lhs_bytes(self, cmp_item: dict) -> list:
        return self._coerce_operand_bytes(cmp_item.get("lhs"), cmp_item.get("type", "CMP32"), cmp_item.get("size", 4))

    def _extract_target_bytes(self, cmp_item: dict) -> list:
        """Converts integer, hex-string, or ASCII comparison into target byte sequences."""
        return self._coerce_operand_bytes(cmp_item.get("val"), cmp_item.get("type", "CMP32"), cmp_item.get("size", 4))

    def parse_trace_log_and_mutate(self, log_path: str) -> list:
        """Parses a trace-cmp log file and generates mutated seeds."""
        if not os.path.exists(log_path):
            return []

        comparisons = []
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    match = CMP_PATTERN.search(line.strip())
                    if match:
                        c_type = match.group('type') or match.group('btype') or match.group('stype')
                        hex_a2 = match.group('arg2') or match.group('barg2')
                        hex_a1 = match.group('arg1') or match.group('barg1')
                        str_s2 = match.group('s2') if match.group('s2') is not None else match.group('bs2')
                        str_s1 = match.group('s1') if match.group('s1') is not None else match.group('bs1')
                        if hex_a2:
                            arg1_val = int(hex_a1, 16) if hex_a1 else None
                            arg2_val = int(hex_a2, 16)
                            size = 4
                            if "8" in c_type:
                                size = 1
                            elif "16" in c_type:
                                size = 2
                            elif "64" in c_type:
                                size = 8
                            comparisons.append({"type": c_type, "lhs": arg1_val, "val": arg2_val, "size": size})
                        elif str_s2 is not None:
                            comparisons.append({"type": c_type, "lhs": str_s1 or "", "val": str_s2})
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
