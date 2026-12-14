#!/usr/bin/env python3
"""
suspicious_point_ranker.py - Suspicious-Point & Vulnerability Hypothesis (VH) Ranker
Implements Team 42 FuzzingBrain & Team Atlanta ATLANTIS Suspicious Point partitioning.
Evaluates functions across cyclomatic complexity, pointer arithmetic density,
critical sink exposure, and sanitization deficits to generate ranked Vulnerability Hypotheses.
"""

import os
import sys
import re
import json
import argparse
from pathlib import Path

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from tree_sitter_engine import SemanticASTParser, parse_project_ast, CRITICAL_SINKS, detect_language

def compute_function_risk(func: dict, is_entrypoint_reachable: bool = False) -> dict:
    """
    Evaluates a function AST dictionary and generates candidate Vulnerability Hypotheses (VH).
    Returns list of hypotheses generated for this function.
    """
    hypotheses = []
    func_name = func.get("name", "")
    file_path = func.get("file", "")
    complexity = func.get("cyclomatic_complexity", 1)
    pointer_ops = func.get("pointer_ops", [])
    pointer_ops_count = len(pointer_ops)
    calls = func.get("calls", [])
    branches = func.get("branches", [])
    start_line = func.get("start_line", 1)
    end_line = func.get("end_line", 1)

    # Bounds checking heuristics: only count an actual clamping/upper-bound/null guard,
    # NOT bare "==" / "!=" comparisons that never validate buffer lengths or integer indices.
    has_bounds_check = False
    for b in branches:
        cond = b.get("condition", "")
        if re.search(r"(?:<|<=|>|>=)\s*(?:sizeof|strlen|len|max|limit|cap|size|bound|\d+)", cond, re.I) or (
            re.search(r"\b(?:len|size|count|cap|bound|max)\b", cond, re.I) and any(op in cond for op in ("<", "<=", ">", ">="))
        ):
            has_bounds_check = True
            break

    # 1. Evaluate Critical Sinks in function
    for call in calls:
        if call.get("is_critical_sink"):
            callee = call.get("callee", "")
            sink_class = call.get("sink_class", "UNKNOWN")
            call_line = call.get("line", start_line)
            raw_call = call.get("raw_call", f"{callee}()")
            args = call.get("args", [])

            # Compute risk score for this sink
            score = 30  # Base for critical sink
            rationale_parts = []

            # Sink severity
            if sink_class == "CODE_EXECUTION":
                score += 35
                rationale_parts.append(f"Unsanitized command execution sink '{callee}'")
                sub_type = "ARBITRARY_COMMAND_INJECTION"
            elif sink_class == "MEMORY_CORRUPTION":
                score += 30
                rationale_parts.append(f"Dangerous memory manipulation sink '{callee}'")
                sub_type = "HEAP_OR_STACK_BUFFER_OVERFLOW"
            elif sink_class == "USE_AFTER_FREE_HAZARD":
                score += 25
                rationale_parts.append(f"Memory release sink '{callee}' indicates potential UAF or double-free hazard")
                sub_type = "USE_AFTER_FREE_HAZARD"
            elif sink_class == "FORMAT_STRING":
                score += 25
                rationale_parts.append(f"Format string sink '{callee}' called")
                sub_type = "FORMAT_STRING_INJECTION"
            elif sink_class == "DESERIALIZATION":
                score += 35
                rationale_parts.append(f"Untrusted object deserialization sink '{callee}'")
                sub_type = "INSECURE_DESERIALIZATION"
            else:
                score += 15
                rationale_parts.append(f"Security-critical sink '{callee}'")
                sub_type = "SECURITY_CRITICAL_SINK"

            # Complexity bonus
            if complexity >= 10:
                score += 15
                rationale_parts.append(f"High cyclomatic complexity ({complexity})")
            elif complexity >= 5:
                score += 8
                rationale_parts.append(f"Moderate cyclomatic complexity ({complexity})")

            # Pointer arithmetic bonus
            if pointer_ops_count > 0:
                score += min(20, pointer_ops_count * 5)
                rationale_parts.append(f"{pointer_ops_count} raw pointer operations/offsets detected in scope")

            # Sanitization deficit
            if not has_bounds_check:
                score += 15
                rationale_parts.append("Absence of strict bounds or range validation in surrounding control branches")

            # Exposure bonus
            if is_entrypoint_reachable or func.get("is_entrypoint"):
                score += 10
                rationale_parts.append("Function is directly reachable from public entrypoint or test harness")

            final_score = min(100, score)
            slicing_var = args[0] if args else (pointer_ops[0]["expr"] if pointer_ops else "")

            hypotheses.append({
                "vuln_class": sink_class,
                "sub_type": sub_type,
                "target_function": func_name,
                "target_file": file_path,
                "line_range": [start_line, end_line],
                "suspicious_line": call_line,
                "suspicious_operation": raw_call,
                "risk_score": final_score,
                "rationale": "; ".join(rationale_parts),
                "slicing_criterion": {"line": call_line, "var": slicing_var},
                "recommended_harness_entry": func_name
            })

    # 2. Evaluate Pure Pointer Arithmetic / Array Indexing without Sinks
    if pointer_ops_count >= 3 and not any(h["vuln_class"] == "MEMORY_CORRUPTION" for h in hypotheses):
        top_op = pointer_ops[0]
        score = 40 + min(25, pointer_ops_count * 4)
        if not has_bounds_check:
            score += 20
        if complexity >= 8:
            score += 15
        final_score = min(100, score)

        hypotheses.append({
            "vuln_class": "MEMORY_CORRUPTION",
            "sub_type": "OUT_OF_BOUNDS_MEMORY_ACCESS",
            "target_function": func_name,
            "target_file": file_path,
            "line_range": [start_line, end_line],
            "suspicious_line": top_op["line"],
            "suspicious_operation": top_op["expr"],
            "risk_score": final_score,
            "rationale": f"Intensive pointer arithmetic ({pointer_ops_count} operations) without explicit bounds check; risk of out-of-bounds pointer indexing",
            "slicing_criterion": {"line": top_op["line"], "var": top_op["expr"]},
            "recommended_harness_entry": func_name
        })

    return hypotheses

class SuspiciousPointRanker:
    """
    Scans project or file and produces ranked Vulnerability Hypotheses.
    """

    def __init__(self, target_dir: str = None, target_file: str = None, language: str = "auto"):
        self.target_dir = os.path.abspath(target_dir) if target_dir else None
        self.target_file = os.path.abspath(target_file) if target_file else None
        self.language = language

    def rank(self, top_n: int = 10) -> dict:
        all_functions = []
        project_dir = self.target_dir

        if self.target_file:
            parser = SemanticASTParser(self.target_file, self.language if self.language != "auto" else None)
            res = parser.parse()
            all_functions = res.get("functions", [])
            project_dir = os.path.dirname(self.target_file)
        elif self.target_dir:
            proj_res = parse_project_ast(self.target_dir, self.language)
            all_functions = proj_res.get("all_functions", [])
        else:
            return {"error": "Must provide target_dir or target_file", "ranked_hypotheses": []}

        # Transitive call-graph reachability from all entrypoints
        call_graph = proj_res.get("call_graph", {}) if (not self.target_file and self.target_dir) else {}
        reachable = {f["name"] for f in all_functions if f.get("is_entrypoint")}
        frontier = list(reachable)
        while frontier:
            cur = frontier.pop(0)
            for callee in call_graph.get(cur, []) or []:
                base_c = str(callee).split(".")[-1]
                for tgt in (callee, base_c):
                    if tgt not in reachable:
                        reachable.add(tgt)
                        frontier.append(tgt)

        raw_hypotheses = []
        for func in all_functions:
            hyps = compute_function_risk(func, is_entrypoint_reachable=(func["name"] in reachable))
            raw_hypotheses.extend(hyps)

        # Sort descending by risk_score
        sorted_hyps = sorted(raw_hypotheses, key=lambda x: x["risk_score"], reverse=True)

        # Assign unique hypothesis IDs: VH-<CLASS_PREFIX>-<IDX>
        ranked = []
        for idx, h in enumerate(sorted_hyps[:top_n], start=1):
            v_class = h["vuln_class"]
            prefix = "MEM"
            if "CODE" in v_class or "CMD" in v_class:
                prefix = "CMD"
            elif "FREE" in v_class or "UAF" in v_class:
                prefix = "UAF"
            elif "FORMAT" in v_class:
                prefix = "FMT"
            elif "DESER" in v_class:
                prefix = "DES"
            elif "SSRF" in v_class:
                prefix = "NET"

            h_copy = dict(h)
            h_copy["hypothesis_id"] = f"VH-{prefix}-{idx:03d}"
            ranked.append(h_copy)

        high_risk_count = sum(1 for h in ranked if h["risk_score"] >= 70)
        avg_score = round(sum(h["risk_score"] for h in ranked) / len(ranked), 1) if ranked else 0

        return {
            "status": "success",
            "project_dir": project_dir,
            "total_functions_scanned": len(all_functions),
            "total_hypotheses_generated": len(raw_hypotheses),
            "high_risk_hypotheses_count": high_risk_count,
            "average_risk_score": avg_score,
            "ranked_hypotheses": ranked
        }

def main():
    parser = argparse.ArgumentParser(description="Suspicious-Point & Vulnerability Hypothesis (VH) Ranker")
    parser.add_argument("--project-dir", help="Project directory to analyze")
    parser.add_argument("--file", help="Single source file to analyze")
    parser.add_argument("--language", choices=["c", "cpp", "go", "python", "java", "js", "ts", "php", "auto"], default="auto", help="Filter target language")
    parser.add_argument("--top-n", type=int, default=10, help="Number of top hypotheses to return")
    parser.add_argument("--out-json", help="Path to write output JSON")

    args = parser.parse_args()

    ranker = SuspiciousPointRanker(target_dir=args.project_dir, target_file=args.file, language=args.language)
    res = ranker.rank(top_n=args.top_n)

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)

    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
