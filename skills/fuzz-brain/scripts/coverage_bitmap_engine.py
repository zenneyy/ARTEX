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
        self.covered_pcs: set[int] = set()
        self.frontier_blocks: set[int] = set()

    def record_pc(self, pc: int):
        if isinstance(pc, int) and pc > 0:
            self.covered_pcs.add(pc)
            self.frontier_blocks.discard(pc)

    def record_frontier_block(self, pc: int):
        if isinstance(pc, int) and pc > 0 and pc not in self.covered_pcs:
            self.frontier_blocks.add(pc)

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
        if getattr(other, "covered_pcs", None):
            self.covered_pcs.update(other.covered_pcs)
            self.frontier_blocks.difference_update(self.covered_pcs)
        if getattr(other, "frontier_blocks", None):
            for fb in other.frontier_blocks:
                if fb not in self.covered_pcs:
                    self.frontier_blocks.add(fb)
        return new_edges

    def sha256(self) -> str:
        return hashlib.sha256(self.bitmap).hexdigest()

    def to_dict(self) -> dict:
        active = self.get_active_edges()
        covered_sorted = sorted(self.covered_pcs)
        frontier_sorted = sorted(self.frontier_blocks - self.covered_pcs)
        out = {
            "total_edges": len(active),
            "density_pct": round((len(active) / MAP_SIZE) * 100.0, 4),
            "bitmap_sha256": self.sha256(),
            "active_edges": active,
            "covered_pcs": [hex(pc) for pc in covered_sorted],
            "frontier_blocks": [hex(pc) for pc in frontier_sorted],
            "covered_pcs_count": len(covered_sorted),
            "frontier_blocks_count": len(frontier_sorted),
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
        self._cfg_cache = None
        self._sym_cache = None

    def _load_binary_symbols(self) -> dict:
        if self._sym_cache is not None:
            return self._sym_cache
        syms = {}
        if not self.binary_path or not os.path.isfile(self.binary_path):
            self._sym_cache = syms
            return syms
        nm = shutil.which("nm")
        if nm:
            try:
                res = subprocess.run(
                    [nm, "-n", "--defined-only", self.binary_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=_cov_timeout(5.0),
                )
                if res.returncode == 0:
                    for line in res.stdout.splitlines():
                        parts = line.split()
                        if len(parts) >= 3 and parts[1] in ("T", "t", "W", "w"):
                            try:
                                syms[parts[2]] = int(parts[0], 16)
                            except ValueError:
                                pass
            except Exception:
                pass
        self._sym_cache = syms
        return syms

    def _load_binary_cfg(self) -> dict:
        """Parses conditional branch targets per function from objdump -d (cached)."""
        if self._cfg_cache is not None:
            return self._cfg_cache
        cfg = {"functions": [], "min_addr": 0, "max_addr": 0}
        if not self.binary_path or not os.path.isfile(self.binary_path):
            self._cfg_cache = cfg
            return cfg
        objdump = shutil.which("objdump")
        if not objdump:
            self._cfg_cache = cfg
            return cfg
        try:
            res = subprocess.run(
                [objdump, "-d", self.binary_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_cov_timeout(8.0),
            )
            if res.returncode != 0 or not res.stdout:
                self._cfg_cache = cfg
                return cfg
            fn_hdr_re = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:")
            insn_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*([a-zA-Z0-9_.]+)\s*(.*)$")
            x86_jcc = {
                "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
                "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno", "jp", "jnp",
                "jcxz", "jecxz", "jrcxz",
            }
            arm_jcc_prefixes = ("b.", "cbz", "cbnz", "tbz", "tbnz")

            cur_fn = None
            insns = []
            min_a, max_a = None, 0

            def _flush_fn():
                if not cur_fn or not insns:
                    return
                branches = []
                for idx, (addr, mnem, ops) in enumerate(insns):
                    mlow = mnem.lower()
                    is_cond = (mlow in x86_jcc) or mlow.startswith(arm_jcc_prefixes)
                    if is_cond:
                        tm = re.search(r"\b([0-9a-fA-F]+)\s+<", ops)
                        if not tm:
                            tm = re.search(r"\b0x([0-9a-fA-F]+)\b", ops)
                        if tm:
                            tgt = int(tm.group(1), 16)
                            fall = insns[idx + 1][0] if idx + 1 < len(insns) else 0
                            branches.append((addr, tgt, fall))
                cur_fn["end"] = insns[-1][0]
                cur_fn["branches"] = branches
                if branches or cur_fn["start"] > 0:
                    cfg["functions"].append(cur_fn)

            for line in res.stdout.splitlines():
                fm = fn_hdr_re.match(line)
                if fm:
                    _flush_fn()
                    s_addr = int(fm.group(1), 16)
                    cur_fn = {"name": fm.group(2), "start": s_addr, "end": s_addr, "branches": []}
                    insns = []
                    continue
                im = insn_re.match(line)
                if im and cur_fn is not None:
                    addr = int(im.group(1), 16)
                    insns.append((addr, im.group(2), im.group(3)))
                    if min_a is None or addr < min_a:
                        min_a = addr
                    if addr > max_a:
                        max_a = addr
            _flush_fn()
            cfg["min_addr"] = min_a or 0
            cfg["max_addr"] = max_a
        except Exception:
            pass
        self._cfg_cache = cfg
        return cfg

    def _populate_frontier_blocks(self, bm: CoverageBitmap, covered_func_names: set = None):
        """Identifies uncovered branch frontier blocks adjacent to covered PCs or covered functions."""
        if not bm.covered_pcs and not covered_func_names:
            return
        cfg = self._load_binary_cfg()
        funcs = cfg.get("functions") or []
        if not funcs:
            return

        covered_set = set(bm.covered_pcs)
        min_a = cfg.get("min_addr", 0)
        max_a = cfg.get("max_addr", 0)

        # Detect ASLR/PIE base shift if covered_pcs lie above static .text range
        rebase_offset = 0
        if covered_set and max_a > 0:
            above = [pc for pc in covered_set if pc > max_a]
            if len(above) == len(covered_set):
                # Align smallest covered PC roughly onto [min_a, max_a] page
                cand_base = (min(above) & ~0xFFF) - (min_a & ~0xFFF)
                if cand_base > 0:
                    rebase_offset = cand_base

        norm_covered = {pc - rebase_offset for pc in covered_set if pc >= rebase_offset}
        func_name_set = set(covered_func_names or ())

        added = 0
        for fn in funcs:
            if added >= 512:
                break
            fn_start, fn_end = fn["start"], fn["end"]
            is_cov_fn = fn["name"] in func_name_set or any(fn_start <= pc <= fn_end for pc in norm_covered)
            if not is_cov_fn:
                continue
            for _bpc, tgt, fall in fn.get("branches", []):
                for cand in (tgt, fall):
                    if cand <= 0:
                        continue
                    real_cand = cand + rebase_offset
                    if cand not in norm_covered and real_cand not in covered_set:
                        bm.record_frontier_block(real_cand)
                        added += 1
                        if added >= 512:
                            break
                if added >= 512:
                    break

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
                    bm.record_pc(pc)
                    cur_loc = ((pc ^ (pc >> 12)) & (MAP_SIZE - 1))
                    bm.record_transition(prev_loc, cur_loc)
                    prev_loc = cur_loc
                    pcs_recorded += 1
            except Exception:
                continue
        if pcs_recorded > 0:
            self._populate_frontier_blocks(bm)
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
                            bm.record_pc(pc)
                            cur_loc = ((pc ^ (pc >> 12)) & (MAP_SIZE - 1))
                            bm.record_transition(prev_loc, cur_loc)
                            prev_loc = cur_loc
                        self._populate_frontier_blocks(bm)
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
                                syms = self._load_binary_symbols()
                                cov_fn_names = set()
                                prev_loc = 0x1000
                                for d in cov_doc.get("data", []):
                                    for fn in d.get("functions", []):
                                        fname = str(fn.get("name", ""))
                                        if fn.get("count", 0) > 0:
                                            cov_fn_names.add(fname)
                                            if fname in syms:
                                                bm.record_pc(syms[fname])
                                            cur_loc = int(hashlib.sha256(fname.encode()).hexdigest()[:4], 16) & (MAP_SIZE - 1)
                                            bm.record_transition(prev_loc, cur_loc)
                                            prev_loc = cur_loc
                                if bm.count_unique_edges() > 0:
                                    self._populate_frontier_blocks(bm, cov_fn_names)
                                    return bm

                    # 4. libFuzzer COVERED_FUNC (-print_coverage=1) hashed on real function names (never seed bytes)
                    covered_funcs = re.findall(r"COVERED_FUNC:\s+hits:\s*\d+\s+edges:\s*\d+/\d+\s+(\S+)", output)
                    if covered_funcs:
                        syms = self._load_binary_symbols()
                        cov_fn_names = set(covered_funcs)
                        prev_loc = 0x1000
                        for fn_name in covered_funcs:
                            if fn_name in syms:
                                bm.record_pc(syms[fn_name])
                            cur_loc = int(hashlib.sha256(fn_name.encode()).hexdigest()[:4], 16) & (MAP_SIZE - 1)
                            bm.record_transition(prev_loc, cur_loc)
                            prev_loc = cur_loc
                        if bm.count_unique_edges() > 0:
                            self._populate_frontier_blocks(bm, cov_fn_names)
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
