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

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

try:
    from interprocedural_taint import SINKS_TAXONOMY, SOURCES_TAXONOMY
    _NON_TARGET_FUNCS = {
        fn.split(".")[-1].split("::")[-1]
        for funcs in SINKS_TAXONOMY.values()
        for fn in funcs
    } | {fn.split(".")[-1].split("::")[-1] for fn in SOURCES_TAXONOMY}
except Exception:
    _NON_TARGET_FUNCS = {
        "memcpy", "memmove", "strcpy", "strcat", "sprintf", "vsprintf", "gets", "bcopy",
        "system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execvpe", "execve",
        "free", "malloc", "calloc", "realloc", "printf", "fprintf", "recv", "read", "fgets", "getenv",
    }
_NON_TARGET_FUNCS.update({"main", "LLVMFuzzerTestOneInput", "fuzzerTestOneInput"})


def _strip_node_qualifier(node_name: str) -> str:
    s = str(node_name or "").strip()
    if "::" in s:
        s = s.split("::")[-1]
    return s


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

    # Determine recommended fuzzing target: strip file:: prefix and never select leaf sinks/sources
    chain = candidate.get("call_chain", [])
    recommended_fuzz_func = ""
    for f in chain:
        clean_fn = _strip_node_qualifier(f)
        leaf = clean_fn.split(".")[-1]
        if clean_fn and clean_fn not in _NON_TARGET_FUNCS and leaf not in _NON_TARGET_FUNCS:
            recommended_fuzz_func = clean_fn
            break
    if not recommended_fuzz_func and chain:
        for f in chain:
            clean_fn = _strip_node_qualifier(f)
            leaf = clean_fn.split(".")[-1]
            if clean_fn and leaf not in _NON_TARGET_FUNCS - {"main"}:
                recommended_fuzz_func = clean_fn
                break

    enriched = dict(candidate)
    enriched["call_trace"] = enriched_trace
    enriched["recommended_fuzz_target"] = recommended_fuzz_func
    return enriched


def main():
    parser = argparse.ArgumentParser(description="Taint Candidate Slicer & Target Exporter")
    parser.add_argument("--taint-json", required=True, help="Path to taint_candidates.json")
    parser.add_argument("--top-n", type=int, default=5, help="Number of top candidates to slice (0 = unlimited)")
    parser.add_argument("--out-json", default="./ranked_taint_slices.json", help="Path to output JSON")

    args = parser.parse_args()

    if not os.path.exists(args.taint_json):
        sys.stderr.write(f"File not found: {args.taint_json}\n")
        sys.exit(1)

    with open(args.taint_json, "r", encoding="utf-8", errors="replace") as f:
        data = json.load(f)

    candidates = data.get("candidates", [])
    unmitigated = [c for c in candidates if not c.get("is_sanitized", False)]
    pool = unmitigated if unmitigated else candidates
    selected = pool if args.top_n <= 0 else pool[:args.top_n]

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
