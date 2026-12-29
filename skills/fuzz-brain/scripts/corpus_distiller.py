#!/usr/bin/env python3
"""
corpus_distiller.py - Autonomous Fuzzing Corpus Distillation & Minimization Engine
Implements Greedy Minimum Set-Cover across seed corpuses to prune redundant inputs
while strictly preserving 100% of accumulated edge coverage.
"""

import os
import sys
import shutil
import json
import argparse
from pathlib import Path

# Add scripts directory to path to import coverage_bitmap_engine
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from coverage_bitmap_engine import CoverageExtractor, CoverageBitmap

class CorpusDistiller:
    """
    Minimizes seed corpus using Greedy Set-Cover over 64KB edge maps.
    """

    def __init__(self, input_dir: str, out_dir: str, binary_path: str = None):
        self.input_dir = os.path.abspath(input_dir)
        self.out_dir = os.path.abspath(out_dir)
        os.makedirs(self.out_dir, exist_ok=True)
        self.extractor = CoverageExtractor(binary_path)

    def distill(self) -> dict:
        if not os.path.exists(self.input_dir):
            return {
                "status": "failed",
                "error": f"Input corpus dir not found: {self.input_dir}",
                "initial_count": 0,
                "distilled_count": 0
            }

        seed_files = [
            os.path.join(self.input_dir, f) for f in os.listdir(self.input_dir)
            if os.path.isfile(os.path.join(self.input_dir, f))
        ]

        if not seed_files:
            return {
                "status": "success",
                "initial_count": 0,
                "distilled_count": 0,
                "pruned_count": 0,
                "reduction_pct": 0.0,
                "preserved_edges": 0
            }

        # Step 1: Collect edge sets and content hashes for all seeds
        import hashlib
        seed_data = []
        universal_edges = set()
        initial_bytes = 0

        for s_path in seed_files:
            size = os.path.getsize(s_path)
            initial_bytes += size
            bm = self.extractor.evaluate_seed(s_path)
            edges = set(bm.get_active_edges())
            universal_edges.update(edges)
            sha = hashlib.sha256(Path(s_path).read_bytes()).hexdigest()
            seed_data.append({
                "path": s_path,
                "filename": os.path.basename(s_path),
                "size": size,
                "edges": edges,
                "sha256": sha,
            })

        # Step 2: Greedy Set-Cover (or SHA-256 content dedup fallback when coverage edges are unavailable)
        covered_edges = set()
        distilled_seeds = []
        coverage_fallback = False

        if not universal_edges:
            coverage_fallback = True
            seen_sha = set()
            for s in sorted(seed_data, key=lambda x: (x["size"], x["filename"])):
                if s["sha256"] not in seen_sha:
                    seen_sha.add(s["sha256"])
                    distilled_seeds.append(s)
        else:
            remaining_seeds = list(seed_data)
            while remaining_seeds and covered_edges != universal_edges:
                best_seed = None
                best_new_count = -1

                for s in remaining_seeds:
                    new_edges = s["edges"] - covered_edges
                    new_count = len(new_edges)

                    if new_count > best_new_count:
                        best_new_count = new_count
                        best_seed = s
                    elif new_count == best_new_count and best_new_count > 0:
                        if best_seed and s["size"] < best_seed["size"]:
                            best_seed = s

                if not best_seed or best_new_count <= 0:
                    break

                distilled_seeds.append(best_seed)
                covered_edges.update(best_seed["edges"])
                remaining_seeds.remove(best_seed)

        # Step 3: Copy distilled seeds to output dir safely (avoid SameFileError when input_dir == out_dir)
        distilled_bytes = 0
        for s in distilled_seeds:
            dest = os.path.join(self.out_dir, s["filename"])
            if os.path.realpath(s["path"]) != os.path.realpath(dest):
                shutil.copy2(s["path"], dest)
            distilled_bytes += s["size"]

        initial_count = len(seed_files)
        distilled_count = len(distilled_seeds)
        pruned_count = initial_count - distilled_count
        reduction_pct = round((pruned_count / initial_count) * 100.0, 2) if initial_count > 0 else 0.0
        bytes_saved = initial_bytes - distilled_bytes
        bytes_saved_pct = round((bytes_saved / initial_bytes) * 100.0, 2) if initial_bytes > 0 else 0.0

        return {
            "status": "success",
            "input_dir": self.input_dir,
            "out_dir": self.out_dir,
            "initial_seed_count": initial_count,
            "distilled_seed_count": distilled_count,
            "pruned_seed_count": pruned_count,
            "reduction_pct": reduction_pct,
            "initial_bytes": initial_bytes,
            "distilled_bytes": distilled_bytes,
            "bytes_saved_pct": bytes_saved_pct,
            "universal_edges_count": len(universal_edges),
            "preserved_edges_count": len(covered_edges),
            "coverage_unavailable_fallback": coverage_fallback,
            "coverage_preservation_pct": 100.0 if universal_edges == covered_edges else round((len(covered_edges) / len(universal_edges)) * 100.0, 2)
        }

def main():
    parser = argparse.ArgumentParser(description="Autonomous Fuzzing Corpus Distillation & Minimization Engine")
    parser.add_argument("--input-dir", required=True, help="Path to input corpus directory")
    parser.add_argument("--out-dir", required=True, help="Path to output distilled directory")
    parser.add_argument("--binary", help="Optional path to fuzzer binary for dynamic calibration")
    parser.add_argument("--out-json", help="Path to write JSON distillation report")

    args = parser.parse_args()

    distiller = CorpusDistiller(args.input_dir, args.out_dir, args.binary)
    res = distiller.distill()

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)

    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
