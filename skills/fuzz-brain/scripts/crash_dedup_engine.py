#!/usr/bin/env python3
"""
crash_dedup_engine.py - High-Throughput Semantic Crash Deduplication Engine
===========================================================================
Part of the ARTEX Cyber Reasoning System (Team 42 FuzzingBrain Benchmark).

Features:
  1. Ingests raw crash artifact directories and ASan traces.
  2. Normalizes traces and clusters crashes into unique bug buckets by canonical signature.
  3. Elects optimal primary crash seed per cluster based on minimum input size.
  4. Catalogs duplicate seeds, hit frequencies, and exploitability rankings.
  5. Emits clean JSON cluster manifests eliminating 90%+ redundant triage workload.
"""

import sys
import os
import re
import json
import argparse
from typing import List, Dict, Any, Optional

# Add parent directory to path to import trace_normalizer
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from trace_normalizer import normalize_trace


def cluster_crashes(crash_items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Groups a list of {seed_path, trace_text, binary} items into unique clusters.
    """
    clusters: Dict[str, Dict[str, Any]] = {}
    total_processed = 0

    for item in crash_items:
        seed_path = item.get("seed_path", "")
        trace_text = item.get("trace_text", "")

        # If trace_text is empty, check if companion trace file exists (e.g. crash-01.txt)
        if not trace_text and seed_path:
            companion_txt = seed_path + ".txt"
            if os.path.isfile(companion_txt):
                with open(companion_txt, "r", encoding="utf-8", errors="replace") as f:
                    trace_text = f.read()

        norm_trace = normalize_trace(trace_text)
        sig = norm_trace.get("canonical_signature")
        has_structured_trace = bool(
            norm_trace.get("is_sanitizer")
            or norm_trace.get("primary_stack")
            or norm_trace.get("fault_site")
        )
        if not sig or not has_structured_trace:
            # Distinct non-sanitizer/empty traces must not collapse into one shared cluster.
            import hashlib
            trace_digest = hashlib.sha256((trace_text or "").encode("utf-8", errors="replace")).hexdigest()[:8] if trace_text else ""
            fallback_key = norm_trace.get("fault_site") or (
                f"{os.path.basename(seed_path)}_{trace_digest}" if seed_path else f"trace_{trace_digest or total_processed}"
            )
            sig = f"fallback_{fallback_key}"

        seed_size = os.path.getsize(seed_path) if seed_path and os.path.isfile(seed_path) else 0
        total_processed += 1

        if sig not in clusters:
            clusters[sig] = {
                "cluster_id": sig,
                "signature": sig,
                "crash_type": norm_trace.get("crash_type", "UNKNOWN"),
                "primitive_class": norm_trace.get("primitive_class", "MEMORY_CORRUPTION"),
                "exploitability": norm_trace.get("exploitability", "UNKNOWN"),
                "fault_site": norm_trace.get("fault_site", "unknown"),
                "primary_seed_path": seed_path,
                "primary_seed_size": seed_size,
                "duplicate_seeds": [],
                "hit_count": 1,
                "trace": norm_trace
            }
        else:
            cluster = clusters[sig]
            cluster["hit_count"] += 1
            if seed_path:
                cluster["duplicate_seeds"].append(seed_path)

            # Elect primary seed with smaller input size
            if seed_size > 0 and (cluster["primary_seed_size"] == 0 or seed_size < cluster["primary_seed_size"]):
                # Demote old primary to duplicate
                if cluster["primary_seed_path"] and cluster["primary_seed_path"] != seed_path:
                    cluster["duplicate_seeds"].append(cluster["primary_seed_path"])
                cluster["primary_seed_path"] = seed_path
                cluster["primary_seed_size"] = seed_size

    unique_list = list(clusters.values())
    # Sort by exploitability priority (CRITICAL/EXPLOITABLE > HIGH > MEDIUM > LOW)
    priority_order = {"CRITICAL": 0, "EXPLOITABLE": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}

    def sort_key(c):
        expl_raw = c.get("exploitability", "") or ""
        expl = expl_raw.split()[0].rstrip(":(") if expl_raw else "UNKNOWN"
        return (priority_order.get(expl.upper(), 4), -c.get("hit_count", 0))

    unique_list.sort(key=sort_key)

    dedup_ratio = 0.0
    if total_processed > 0:
        dedup_ratio = round((total_processed - len(unique_list)) / total_processed, 4)

    return {
        "status": "success",
        "total_crashes": total_processed,
        "unique_bugs": len(unique_list),
        "dedup_ratio": dedup_ratio,
        "clusters": unique_list
    }


def scan_crash_directory(crash_dir: str) -> List[Dict[str, Any]]:
    """Scans a directory for crash artifact files and their associated traces."""
    items = []
    if not os.path.isdir(crash_dir):
        return items

    for root, _, files in os.walk(crash_dir):
        for fname in files:
            # Match crash-*, leak-*, oom-*, timeout-*, crash_iter_* or *.crash
            if (
                fname.startswith(("crash-", "leak-", "oom-", "timeout-", "crash_iter_"))
                or fname.endswith(".crash")
            ):
                # Ignore .txt companion files as seeds
                if fname.endswith(".txt"):
                    continue
                fpath = os.path.join(root, fname)
                items.append({
                    "seed_path": fpath,
                    "trace_text": ""
                })

    return items


def main():
    parser = argparse.ArgumentParser(description="ARTEX Crash Deduplication Engine")
    parser.add_argument("--crash-dir", help="Directory containing crash artifact files")
    parser.add_argument("--manifest-file", help="JSON file containing array of {seed_path, trace_text} objects")
    parser.add_argument("--out", help="Output path for deduplication manifest")
    args = parser.parse_args()

    items = []
    if args.manifest_file and os.path.isfile(args.manifest_file):
        with open(args.manifest_file, "r", encoding="utf-8", errors="replace") as f:
            items = json.load(f)
    elif args.crash_dir:
        items = scan_crash_directory(args.crash_dir)
    else:
        # Read from stdin
        raw_in = sys.stdin.read().strip()
        if raw_in:
            try:
                items = json.loads(raw_in)
            except json.JSONDecodeError:
                items = [{"seed_path": "", "trace_text": raw_in}]

    result = cluster_crashes(items)
    out_json = json.dumps(result, indent=2)

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(out_json)

    print(out_json)


if __name__ == "__main__":
    main()
