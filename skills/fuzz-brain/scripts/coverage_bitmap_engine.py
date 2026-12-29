#!/usr/bin/env python3
"""
coverage_bitmap_engine.py - Sancov 64KB Edge-Coverage Bitmap Engine
Implements AFL/LibAFL-compatible 64KB transition edge bitmaps, edge hashing
((prev_loc >> 1) ^ cur_loc), logarithmic hit count bucketing, and delta coverage extraction.
"""

import os
import sys
import re
import glob
import json
import shutil
import struct
import hashlib
import argparse
import tempfile
import subprocess
from pathlib import Path

MAP_SIZE = 65536  # Standard 64KB AFL bitmap

# AFL log2 hit-count bucketing lookup table (0 to 255)
COUNT_CLASS_LOOKUP = bytearray(256)
for i in range(256):
    if i == 0:
        COUNT_CLASS_LOOKUP[i] = 0
    elif i == 1:
        COUNT_CLASS_LOOKUP[i] = 1
    elif i == 2:
        COUNT_CLASS_LOOKUP[i] = 2
    elif i == 3:
        COUNT_CLASS_LOOKUP[i] = 3
    elif 4 <= i <= 7:
        COUNT_CLASS_LOOKUP[i] = 4
    elif 8 <= i <= 15:
        COUNT_CLASS_LOOKUP[i] = 8
    elif 16 <= i <= 31:
        COUNT_CLASS_LOOKUP[i] = 16
    elif 32 <= i <= 127:
        COUNT_CLASS_LOOKUP[i] = 32
    else:
        COUNT_CLASS_LOOKUP[i] = 64

def compute_edge_id(prev_loc: int, cur_loc: int) -> int:
    """Computes transition edge ID: ((prev >> 1) ^ cur) & 0xFFFF."""
    return ((prev_loc >> 1) ^ cur_loc) & (MAP_SIZE - 1)

class CoverageBitmap:
    """
    Maintains a 64KB transition edge bitmap.
    """

    def __init__(self, raw_bytes: bytes = None):
        if raw_bytes and len(raw_bytes) == MAP_SIZE:
            self.bitmap = bytearray(raw_bytes)
        else:
            self.bitmap = bytearray(MAP_SIZE)
        self.synthetic = False
        self.observed_cov_count = 0

    def record_transition(self, prev_loc: int, cur_loc: int):
        edge_id = compute_edge_id(prev_loc, cur_loc)
        cur_val = self.bitmap[edge_id]
        if cur_val < 255:
            self.bitmap[edge_id] = cur_val + 1

    def record_edge(self, edge_id: int, count: int = 1):
        idx = edge_id & (MAP_SIZE - 1)
        cur_val = self.bitmap[idx]
        self.bitmap[idx] = min(255, cur_val + count)

    def classify_counts(self) -> bytearray:
        """Applies AFL logarithmic hit-count bucketing."""
        classified = bytearray(MAP_SIZE)
        for i in range(MAP_SIZE):
            val = self.bitmap[i]
            if val > 0:
                classified[i] = COUNT_CLASS_LOOKUP[val]
        return classified

    def count_unique_edges(self) -> int:
        return sum(1 for b in self.bitmap if b > 0)

    def get_active_edges(self) -> list:
        return [idx for idx, b in enumerate(self.bitmap) if b > 0]

    def merge(self, other: "CoverageBitmap") -> int:
        """Merges other bitmap into self; returns number of newly discovered edges."""
        new_edges = 0
        for i in range(MAP_SIZE):
            if other.bitmap[i] > 0:
                if self.bitmap[i] == 0:
                    new_edges += 1
                self.bitmap[i] = min(255, self.bitmap[i] + other.bitmap[i])
        return new_edges

    def sha256(self) -> str:
        return hashlib.sha256(self.bitmap).hexdigest()

    def to_dict(self) -> dict:
        active = self.get_active_edges()
        out = {
            "total_edges": len(active),
            "density_pct": round((len(active) / MAP_SIZE) * 100.0, 4),
            "bitmap_sha256": self.sha256(),
            "active_edges": active,
            "synthetic": bool(self.synthetic),
        }
        if self.observed_cov_count > 0:
            out["observed_cov_count"] = self.observed_cov_count
        return out


def _cov_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    if not raw:
        return base
    try:
        return max(0.5, base * max(0.1, float(raw)))
    except ValueError:
        return base


class CoverageExtractor:
    """
    Extracts edge coverage by running a binary or analyzing trace logs.
    """

    def __init__(self, binary_path: str):
        self.binary_path = os.path.abspath(binary_path) if binary_path else ""

    def _parse_sancov_files(self, cov_dir: str, bm: CoverageBitmap) -> int:
        """Read raw .sancov PC tables (little- or big-endian) produced by Sanitizer dump_coverage=1."""
        pcs_recorded = 0
        prev_loc = 0x1000
        for sc_path in glob.glob(os.path.join(cov_dir, "*.sancov")):
            try:
                raw = Path(sc_path).read_bytes()
                if len(raw) < 8:
                    continue
                le_magic = struct.unpack("<Q", raw[:8])[0]
                be_magic = struct.unpack(">Q", raw[:8])[0]
                if le_magic == 0xC0BFFFFFFFFFFF64:
                    fmt, width = "<Q", 8
                elif le_magic == 0xC0BFFFFFFFFFFF32:
                    fmt, width = "<I", 4
                elif be_magic == 0xC0BFFFFFFFFFFF64:
                    fmt, width = ">Q", 8
                elif be_magic == 0xC0BFFFFFFFFFFF32:
                    fmt, width = ">I", 4
                else:
                    continue
                for off in range(8, len(raw) - width + 1, width):
                    pc = struct.unpack(fmt, raw[off:off + width])[0]
                    if pc == 0:
                        continue
                    cur_loc = ((pc ^ (pc >> 12)) & (MAP_SIZE - 1))
                    bm.record_transition(prev_loc, cur_loc)
                    prev_loc = cur_loc
                    pcs_recorded += 1
            except Exception:
                continue
        return pcs_recorded

    def _run_afl_showmap(self, seed_path: str, bm: CoverageBitmap) -> bool:
        """Extract genuine AFL++ tuple edge hits via afl-showmap when available."""
        showmap = shutil.which("afl-showmap")
        if not showmap:
            return False
        try:
            res = subprocess.run(
                [showmap, "-q", "-o", "-", "--", self.binary_path, seed_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_cov_timeout(5.0),
            )
            hits = 0
            for line in (res.stdout or "").splitlines():
                if ":" in line:
                    left, right = line.strip().split(":", 1)
                    if left.isdigit() and right.isdigit():
                        bm.record_edge(int(left), int(right))
                        hits += 1
            return hits > 0
        except Exception:
            return False

    def evaluate_seed(self, seed_path: str) -> CoverageBitmap:
        bm = CoverageBitmap()
        if not self.binary_path or not os.path.exists(self.binary_path):
            return bm

        if self._run_afl_showmap(seed_path, bm):
            return bm

        with tempfile.TemporaryDirectory(prefix="artex_cov_") as tmpdir:
            profraw = os.path.join(tmpdir, "seed.profraw")
            env = os.environ.copy()
            opts = f"detect_leaks=0:dump_coverage=1:coverage_dir={tmpdir}"
            env["ASAN_OPTIONS"] = opts
            env["UBSAN_OPTIONS"] = f"dump_coverage=1:coverage_dir={tmpdir}"
            env["MSAN_OPTIONS"] = f"dump_coverage=1:coverage_dir={tmpdir}"
            env["LLVM_PROFILE_FILE"] = profraw

            try:
                attempts = []
                if os.path.isfile(seed_path):
                    seed_dir = os.path.join(tmpdir, "seed_corpus")
                    os.makedirs(seed_dir, exist_ok=True)
                    dst_seed = os.path.join(seed_dir, os.path.basename(seed_path) or "seed")
                    shutil.copy2(seed_path, dst_seed)
                    # Try corpus-dir mode first so libFuzzer prints cov:/ft:/NEW_PC:/COVERED_FUNC:
                    attempts.append([self.binary_path, seed_dir, "-runs=0", "-print_pcs=1", "-print_coverage=1", "-print_final_stats=1"])
                attempts.append([self.binary_path, seed_path, "-runs=1", "-print_pcs=1", "-print_final_stats=1"])
                attempts.append([self.binary_path, seed_path])

                for run_cmd in attempts:
                    res = subprocess.run(
                        run_cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=_cov_timeout(8.0),
                        env=env,
                    )
                    output = (res.stderr or "") + "\n" + (res.stdout or "")

                    # 1. Real .sancov binary PC dump
                    if self._parse_sancov_files(tmpdir, bm) > 0:
                        return bm

                    # 2. Real libFuzzer NEW_PC trace
                    new_pcs = [int(h, 16) for h in re.findall(r"NEW_PC:\s*(0x[0-9a-fA-F]+)", output)]
                    if new_pcs:
                        prev_loc = 0x1000
                        for pc in new_pcs:
                            cur_loc = ((pc ^ (pc >> 12)) & (MAP_SIZE - 1))
                            bm.record_transition(prev_loc, cur_loc)
                            prev_loc = cur_loc
                        return bm

                    # 3. llvm-profdata + llvm-cov export JSON region/branch coverage if profraw generated
                    if os.path.exists(profraw) and shutil.which("llvm-profdata") and shutil.which("llvm-cov"):
                        profdata = os.path.join(tmpdir, "seed.profdata")
                        mr = subprocess.run(
                            ["llvm-profdata", "merge", "-sparse", profraw, "-o", profdata],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=_cov_timeout(5.0),
                        )
                        if mr.returncode == 0 and os.path.exists(profdata):
                            er = subprocess.run(
                                ["llvm-cov", "export", self.binary_path, f"-instr-profile={profdata}"],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=_cov_timeout(5.0),
                            )
                            if er.returncode == 0 and er.stdout:
                                cov_doc = json.loads(er.stdout)
                                prev_loc = 0x1000
                                for d in cov_doc.get("data", []):
                                    for fn in d.get("functions", []):
                                        if fn.get("count", 0) > 0:
                                            cur_loc = int(hashlib.sha256(str(fn.get("name", "")).encode()).hexdigest()[:4], 16) & (MAP_SIZE - 1)
                                            bm.record_transition(prev_loc, cur_loc)
                                            prev_loc = cur_loc
                                if bm.count_unique_edges() > 0:
                                    return bm

                    # 4. libFuzzer COVERED_FUNC (-print_coverage=1) hashed on real function names (never seed bytes)
                    covered_funcs = re.findall(r"COVERED_FUNC:\s+hits:\s*\d+\s+edges:\s*\d+/\d+\s+(\S+)", output)
                    if covered_funcs:
                        prev_loc = 0x1000
                        for fn_name in covered_funcs:
                            cur_loc = int(hashlib.sha256(fn_name.encode()).hexdigest()[:4], 16) & (MAP_SIZE - 1)
                            bm.record_transition(prev_loc, cur_loc)
                            prev_loc = cur_loc
                        if bm.count_unique_edges() > 0:
                            return bm

                    # 5. Count-only fallback when cov: N is reported without PCs/functions; never fabricate per-seed edges
                    cov_match = re.search(r"cov:\s*(\d+)", output)
                    if cov_match and int(cov_match.group(1)) > 0:
                        bm.synthetic = True
                        bm.observed_cov_count = int(cov_match.group(1))
                        return bm

                    # Stop trying extra libFuzzer flag variants if binary is non-libFuzzer and already ran cleanly
                    if "-runs=1" in run_cmd and ("unknown option" in output.lower() or "unrecognized" in output.lower()):
                        continue
            except Exception:
                pass
        return bm

    def evaluate_corpus(self, corpus_dir: str) -> tuple:
        """Evaluates all seeds in corpus_dir, accumulating real coverage bitmap."""
        cumulative_bm = CoverageBitmap()
        seed_coverage_map = {}

        if not os.path.exists(corpus_dir):
            return cumulative_bm, seed_coverage_map

        seed_files = [os.path.join(corpus_dir, f) for f in os.listdir(corpus_dir)
                      if os.path.isfile(os.path.join(corpus_dir, f))]

        for s_file in seed_files:
            seed_bm = self.evaluate_seed(s_file)
            cumulative_bm.merge(seed_bm)
            seed_coverage_map[s_file] = seed_bm.get_active_edges()

        return cumulative_bm, seed_coverage_map

def main():
    parser = argparse.ArgumentParser(description="Sancov 64KB Edge-Coverage Bitmap Engine")
    parser.add_argument("--binary", help="Path to instrumented fuzzer binary")
    parser.add_argument("--seed", help="Path to single seed file")
    parser.add_argument("--corpus", help="Path to corpus directory")
    parser.add_argument("--baseline-bitmap", help="Optional path to baseline bitmap JSON")
    parser.add_argument("--out-json", help="Path to write output JSON")

    args = parser.parse_args()

    extractor = CoverageExtractor(args.binary)

    if args.corpus:
        cumulative_bm, seed_map = extractor.evaluate_corpus(args.corpus)
        result = cumulative_bm.to_dict()
        result["total_seeds"] = len(seed_map)
    elif args.seed:
        seed_bm = extractor.evaluate_seed(args.seed)
        result = seed_bm.to_dict()
        result["seed_file"] = args.seed
    else:
        sys.stderr.write("Must specify --seed or --corpus\n")
        sys.exit(1)

    # Check baseline delta if provided
    if args.baseline_bitmap and os.path.exists(args.baseline_bitmap):
        try:
            with open(args.baseline_bitmap, "r", encoding="utf-8") as f:
                base_data = json.load(f)
                base_edges = set(base_data.get("active_edges", []))
                cur_edges = set(result.get("active_edges", []))
                new_edges = cur_edges - base_edges
                result["new_edges_count"] = len(new_edges)
                result["new_edges"] = sorted(list(new_edges))
        except Exception:
            pass

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
