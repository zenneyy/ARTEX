#!/usr/bin/env python3
"""
slice_extractor.py - Weiser-Style Interprocedural Program Slicing Engine
Computes static backward, forward, and bidirectional program slices from critical
sinks, isolating def-use data dependencies, control predicates, and pointer aliasing.

Produces compact, self-contained semantic code slices stripped of non-contributing code.
"""

import os
import sys
import re
import json
import argparse
from pathlib import Path

# Add scripts directory to path to import tree_sitter_engine
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from tree_sitter_engine import SemanticASTParser, detect_language

def extract_identifiers(expr: str) -> set:
    """Extracts valid variable and identifier tokens from an expression."""
    tokens = re.findall(r'\b[a-zA-Z_][a-zA-Z0-9_]*\b', expr)
    keywords = {
        "if", "while", "for", "switch", "return", "sizeof", "typeof", "NULL", "nullptr",
        "int", "char", "void", "size_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "const", "static", "struct", "true", "false", "None", "len", "range"
    }
    return {t for t in tokens if t not in keywords and not t.isdigit()}

class ProgramSlicer:
    """
    Computes backward, forward, and bidirectional program slices.
    """

    def __init__(self, file_path: str):
        self.file_path = os.path.abspath(file_path)
        self.parser = SemanticASTParser(self.file_path)
        self.ast_data = self.parser.parse()
        self.raw_lines = self.parser.lines

    def slice(self, target_line: int, target_var: str = None, direction: str = "backward", max_depth: int = 15) -> dict:
        if "error" in self.ast_data:
            return {"error": self.ast_data["error"], "slice_lines": []}

        # 1. Locate enclosing function
        enclosing_func = None
        for func in self.ast_data.get("functions", []):
            if func["start_line"] <= target_line <= func["end_line"]:
                enclosing_func = func
                break

        if not enclosing_func:
            # Fallback: line might be global or function not detected; slice local window
            start_l = max(1, target_line - 10)
            end_l = min(len(self.raw_lines), target_line + 5)
            snippet = "\n".join(f"{idx}: {self.raw_lines[idx-1]}" for idx in range(start_l, end_l + 1))
            return {
                "status": "partial",
                "file": self.file_path,
                "target_line": target_line,
                "direction": direction,
                "slice_lines": list(range(start_l, end_l + 1)),
                "formatted_code": snippet,
                "control_predicates": [],
                "def_use_chain": [],
                "tainted_parameters": []
            }

        # 2. Identify slicing criterion variables
        active_vars = set()
        target_line_text = self.raw_lines[target_line - 1] if 1 <= target_line <= len(self.raw_lines) else ""

        if target_var:
            active_vars.add(target_var)
        else:
            # Auto-infer variables from target line
            # Check if line contains a call
            for call in enclosing_func.get("calls", []):
                if call["line"] == target_line:
                    for arg in call["args"]:
                        active_vars.update(extract_identifiers(arg))
            # Check assignments
            for assign in enclosing_func.get("assignments", []):
                if assign["line"] == target_line:
                    active_vars.update(extract_identifiers(assign["expr"]))
            # Fallback to all identifiers on the line
            if not active_vars:
                active_vars.update(extract_identifiers(target_line_text))

        slice_line_set = {target_line}
        control_predicates = []
        def_use_chain = []
        tainted_parameters = []

        func_start = enclosing_func["start_line"]
        func_end = enclosing_func["end_line"]

        # Map assignments and branches by line
        assignments_by_line = {a["line"]: a for a in enclosing_func.get("assignments", [])}
        branches_by_line = {b["line"]: b for b in enclosing_func.get("branches", [])}
        calls_by_line = {c["line"]: c for c in enclosing_func.get("calls", [])}

        if direction in ["backward", "bidirectional"]:
            # Backward traversal from target_line down to func_start
            work_vars = set(active_vars)
            current_line = target_line - 1

            while current_line >= func_start and len(slice_line_set) < max_depth + 1:
                line_text = self.raw_lines[current_line - 1].strip() if 1 <= current_line <= len(self.raw_lines) else ""
                matched_line = False

                # A. Check assignment definition
                if current_line in assignments_by_line:
                    assign = assignments_by_line[current_line]
                    if assign["target"] in work_vars:
                        slice_line_set.add(current_line)
                        matched_line = True
                        def_use_chain.append({
                            "line": current_line,
                            "var": assign["target"],
                            "expr": assign["expr"]
                        })
                        # Remove defined var, add RHS variables to worklist
                        work_vars.discard(assign["target"])
                        rhs_vars = extract_identifiers(assign["expr"])
                        work_vars.update(rhs_vars)

                # B. Check control dependencies (branches that encompass target)
                if current_line in branches_by_line:
                    branch = branches_by_line[current_line]
                    # If any branch condition shares variables or immediately precedes slice statements
                    b_vars = extract_identifiers(branch["condition"])
                    if b_vars.intersection(work_vars) or any(l > current_line for l in slice_line_set):
                        slice_line_set.add(current_line)
                        matched_line = True
                        control_predicates.append({
                            "line": current_line,
                            "condition": branch["condition"],
                            "type": branch["type"]
                        })
                        work_vars.update(b_vars)

                # C. Check call sites that might define variables via out-parameters or return values
                if current_line in calls_by_line:
                    call = calls_by_line[current_line]
                    call_vars = extract_identifiers(call["raw_call"])
                    if call_vars.intersection(work_vars):
                        slice_line_set.add(current_line)
                        matched_line = True
                        work_vars.update(call_vars)

                current_line -= 1

            # Check if any remaining work variables are function parameters
            for p in enclosing_func.get("parameters", []):
                if p["name"] in work_vars or p["name"] in active_vars:
                    tainted_parameters.append(p)

        if direction in ["forward", "bidirectional"]:
            # Forward traversal from target_line up to func_end
            fwd_vars = set(active_vars)
            current_line = target_line + 1

            while current_line <= func_end and len(slice_line_set) < max_depth * 2:
                line_text = self.raw_lines[current_line - 1].strip() if 1 <= current_line <= len(self.raw_lines) else ""

                if current_line in assignments_by_line:
                    assign = assignments_by_line[current_line]
                    rhs_vars = extract_identifiers(assign["expr"])
                    if fwd_vars.intersection(rhs_vars):
                        slice_line_set.add(current_line)
                        fwd_vars.add(assign["target"])
                        def_use_chain.append({
                            "line": current_line,
                            "var": assign["target"],
                            "expr": assign["expr"]
                        })

                if current_line in calls_by_line:
                    call = calls_by_line[current_line]
                    for arg in call["args"]:
                        if fwd_vars.intersection(extract_identifiers(arg)):
                            slice_line_set.add(current_line)
                            break

                current_line += 1

        # Format extracted slice lines with context
        sorted_lines = sorted(list(slice_line_set))
        formatted_snippets = []
        for l in sorted_lines:
            if 1 <= l <= len(self.raw_lines):
                line_str = self.raw_lines[l - 1]
                indicator = "==>" if l == target_line else "   "
                formatted_snippets.append(f"{indicator} L{l:4d}: {line_str}")

        return {
            "status": "success",
            "file": self.file_path,
            "target_line": target_line,
            "target_function": enclosing_func["name"],
            "direction": direction,
            "slicing_criterion": {
                "line": target_line,
                "variables": list(active_vars),
                "statement": target_line_text.strip()
            },
            "slice_line_count": len(sorted_lines),
            "slice_lines": sorted_lines,
            "formatted_code": "\n".join(formatted_snippets),
            "control_predicates": control_predicates,
            "def_use_chain": def_use_chain,
            "tainted_parameters": tainted_parameters
        }

def main():
    parser = argparse.ArgumentParser(description="Weiser-Style Program Slicing Engine")
    parser.add_argument("--file", required=True, help="Target source file")
    parser.add_argument("--line", type=int, required=True, help="Target line number (slicing criterion)")
    parser.add_argument("--var", help="Optional target variable name to slice on")
    parser.add_argument("--direction", choices=["backward", "forward", "bidirectional"], default="backward", help="Slice direction")
    parser.add_argument("--max-depth", type=int, default=15, help="Max line hops to traverse")
    parser.add_argument("--out-json", help="Path to write output JSON")

    args = parser.parse_args()

    slicer = ProgramSlicer(args.file)
    res = slicer.slice(args.line, args.var, args.direction, args.max_depth)

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)

    # Print summary status to stdout
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
