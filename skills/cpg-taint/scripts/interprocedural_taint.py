#!/usr/bin/env python3
"""
interprocedural_taint.py - Whole-Program Interprocedural Taint Propagation Engine
Traces dataflow cross-translation-unit from external sources into critical sinks
using graph-based reachability and parameter-to-argument bindings.
"""

import os
import sys
import re
import json
import argparse
import networkx as nx

# Comprehensive Sink Taxonomy
SINKS_TAXONOMY = {
    "MEMORY_CORRUPTION": [
        "memcpy", "memmove", "strcpy", "strcat", "sprintf", "vsprintf",
        "gets", "bcopy"
    ],
    "CODE_EXECUTION": [
        "system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"
    ],
    "ARBITRARY_READ": [
        "fopen", "open", "readlink", "unlink", "remove", "access"
    ],
    "FORMAT_STRING": [
        "printf", "fprintf", "sprintf", "vprintf", "vfprintf", "syslog"
    ],
    "ALLOCATION_OVERFLOW": [
        "malloc", "calloc", "realloc"
    ],
    "USE_AFTER_FREE": [
        "free"
    ]
}

SOURCES_TAXONOMY = [
    "recv", "recvfrom", "read", "readlink", "fgets", "fread", "getenv",
    "main", "LLVMFuzzerTestOneInput", "socket_read", "http_read"
]

SANITIZERS_REGEX = re.compile(
    r'\b(snprintf|strncpy|strncat|validate|sanitize|escape|sizeof|bounds_check|is_safe|clean)\b',
    re.IGNORECASE
)

def build_sink_lookup():
    lookup = {}
    for vuln_class, funcs in SINKS_TAXONOMY.items():
        for f in funcs:
            lookup[f] = vuln_class
    return lookup

def is_source_function(G: nx.DiGraph, func_name: str, node_data: dict) -> bool:
    if func_name in SOURCES_TAXONOMY:
        return True
    if node_data.get("is_entrypoint"):
        return True
    # If parameters include argv, buffer, or raw data, but only if it has no callers in project (external interface)
    if G.in_degree(func_name) == 0:
        params = node_data.get("parameters", [])
        for p in params:
            p_name = p.get("name", "").lower()
            if "data" in p_name or "buf" in p_name or "packet" in p_name or "payload" in p_name or "argv" in p_name:
                return True
    return False

def trace_interprocedural_paths(G: nx.DiGraph, sink_class_filter: str = "") -> list:
    """Finds all directed dataflow paths from sources to sinks."""
    sink_lookup = build_sink_lookup()
    
    # 1. Identify all source nodes and sink nodes
    source_nodes = []
    sink_nodes = []

    for node, data in G.nodes(data=True):
        if is_source_function(G, node, data):
            source_nodes.append(node)
        if node in sink_lookup:
            vuln_class = sink_lookup[node]
            if not sink_class_filter or vuln_class == sink_class_filter:
                sink_nodes.append((node, vuln_class))

    candidates = []
    seen_chains = set()

    # 2. For each source and sink, find reachability
    for src in source_nodes:
        for sink_func, vuln_class in sink_nodes:
            if not nx.has_path(G, src, sink_func):
                continue

            # Retrieve simple paths up to cutoff length 8 to avoid path explosion
            try:
                paths = list(nx.all_simple_paths(G, src, sink_func, cutoff=8))
            except Exception:
                paths = []

            for path in paths:
                chain_key = "->".join(path)
                if chain_key in seen_chains:
                    continue
                seen_chains.add(chain_key)

                # Trace detailed hop information
                call_trace = []
                is_sanitized = False

                for i in range(len(path) - 1):
                    caller = path[i]
                    callee = path[i+1]
                    edge_data = G.get_edge_data(caller, callee, default={})
                    
                    hop_file = edge_data.get("file", "")
                    hop_line = edge_data.get("line", 0)
                    hop_args = edge_data.get("args", [])
                    raw_call = edge_data.get("raw_call", "")

                    if raw_call and SANITIZERS_REGEX.search(raw_call):
                        is_sanitized = True

                    call_trace.append({
                        "caller": caller,
                        "callee": callee,
                        "file": hop_file,
                        "line": hop_line,
                        "args": hop_args,
                        "raw_call": raw_call
                    })

                # Calculate confidence score
                score = 80
                if is_sanitized:
                    score = 25
                elif vuln_class == "MEMORY_CORRUPTION":
                    score = 90
                elif vuln_class == "CODE_EXECUTION":
                    score = 95

                # Penalize overly deep call stacks slightly
                score -= min(15, (len(path) - 2) * 3)
                score = max(10, min(100, score))

                last_hop = call_trace[-1] if call_trace else {}

                candidates.append({
                    "candidate_id": f"TAINT-{vuln_class[:4]}-{len(candidates)+1:03d}",
                    "vuln_class": vuln_class,
                    "sink_function": sink_func,
                    "sink_file": last_hop.get("file", ""),
                    "sink_line": last_hop.get("line", 0),
                    "sink_call": last_hop.get("raw_call", f"{sink_func}(...)"),
                    "source_function": src,
                    "source_file": G.nodes[src].get("file", ""),
                    "source_line": G.nodes[src].get("start_line", 0),
                    "call_chain": path,
                    "call_trace": call_trace,
                    "is_sanitized": is_sanitized,
                    "exploitability_score": score
                })

    # Sort candidates by score descending
    candidates.sort(key=lambda x: x["exploitability_score"], reverse=True)
    return candidates

def main():
    parser = argparse.ArgumentParser(description="Interprocedural Taint Propagation Engine")
    parser.add_argument("--call-graph", required=True, help="Path to call_graph.json")
    parser.add_argument("--sink-class", default="", help="Filter by vulnerability class")
    parser.add_argument("--out-json", default="./taint_candidates.json", help="Path to output JSON")

    args = parser.parse_args()

    if not os.path.exists(args.call_graph):
        sys.stderr.write(f"Call graph not found: {args.call_graph}\n")
        sys.exit(1)

    with open(args.call_graph, "r", encoding="utf-8") as f:
        cg_json = json.load(f)

    graph_data = cg_json.get("graph_data", cg_json)
    G = nx.node_link_graph(graph_data)

    candidates = trace_interprocedural_paths(G, args.sink_class)

    result = {
        "status": "success",
        "total_candidates": len(candidates),
        "unmitigated_count": len([c for c in candidates if not c["is_sanitized"]]),
        "sanitized_count": len([c for c in candidates if c["is_sanitized"]]),
        "candidates": candidates
    }

    out_json = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
