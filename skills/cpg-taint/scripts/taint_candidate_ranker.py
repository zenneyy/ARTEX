#!/usr/bin/env python3
"""
taint_candidate_ranker.py - Taint Candidate Slicer & Fuzzer Target Exporter
Extracts multi-hop source code slices, branch constraints, and prioritizes
target entrypoint functions for autonomous fuzzer harness synthesis.
"""

import os
import sys
import json
import argparse
from pathlib import Path

def extract_source_slice(file_path: str, line_no: int, window: int = 2) -> list:
    """Reads lines around line_no from file_path."""
    if not os.path.exists(file_path) or line_no <= 0:
        return []

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            all_lines = f.readlines()
    except Exception:
        return []

    start = max(0, line_no - window - 1)
    end = min(len(all_lines), line_no + window)

    slice_lines = []
    for idx in range(start, end):
        slice_lines.append({
            "line": idx + 1,
            "text": all_lines[idx].rstrip(),
            "is_target": (idx + 1 == line_no)
        })
    return slice_lines

def enrich_candidate_with_slices(candidate: dict) -> dict:
    """Enriches candidate with actual source code lines across all hops."""
    call_trace = candidate.get("call_trace", [])
    enriched_trace = []

    for hop in call_trace:
        file_path = hop.get("file", "")
        line_no = hop.get("line", 0)
        source_slice = extract_source_slice(file_path, line_no, window=1)
        enriched_hop = dict(hop)
        enriched_hop["source_slice"] = source_slice
        enriched_trace.append(enriched_hop)

    # Determine recommended fuzzing target
    # If call chain is [main, parse_header, decode_chunk, memcpy]
    # The optimal fuzz target is parse_header or decode_chunk (closest reachable intermediary)
    chain = candidate.get("call_chain", [])
    recommended_fuzz_func = ""
    if len(chain) >= 2:
        # Pick the first non-main function in chain
        for f in chain:
            if f != "main" and f not in ["memcpy", "free", "system", "strcpy"]:
                recommended_fuzz_func = f
                break
    if not recommended_fuzz_func and chain:
        recommended_fuzz_func = chain[0]

    enriched = dict(candidate)
    enriched["call_trace"] = enriched_trace
    enriched["recommended_fuzz_target"] = recommended_fuzz_func
    return enriched

def main():
    parser = argparse.ArgumentParser(description="Taint Candidate Slicer & Target Exporter")
    parser.add_argument("--taint-json", required=True, help="Path to taint_candidates.json")
    parser.add_argument("--top-n", type=int, default=5, help="Number of top candidates to slice")
    parser.add_argument("--out-json", default="./ranked_taint_slices.json", help="Path to output JSON")

    args = parser.parse_args()

    if not os.path.exists(args.taint_json):
        sys.stderr.write(f"File not found: {args.taint_json}\n")
        sys.exit(1)

    with open(args.taint_json, "r", encoding="utf-8") as f:
        data = json.load(f)

    candidates = data.get("candidates", [])
    unmitigated = [c for c in candidates if not c.get("is_sanitized", False)]
    
    selected = unmitigated[:args.top_n] if unmitigated else candidates[:args.top_n]

    enriched_candidates = []
    fuzzing_targets = []

    for cand in selected:
        enr = enrich_candidate_with_slices(cand)
        enriched_candidates.append(enr)
        if enr.get("recommended_fuzz_target"):
            fuzzing_targets.append({
                "function": enr["recommended_fuzz_target"],
                "vuln_class": enr["vuln_class"],
                "sink_function": enr["sink_function"],
                "exploitability_score": enr["exploitability_score"],
                "candidate_id": enr["candidate_id"]
            })

    result = {
        "status": "success",
        "top_candidates_count": len(enriched_candidates),
        "fuzzing_targets": fuzzing_targets,
        "ranked_slices": enriched_candidates
    }

    out_json = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
