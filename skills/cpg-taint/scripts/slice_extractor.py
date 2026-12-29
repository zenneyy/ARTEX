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
from collections import defaultdict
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

        # Multi-entry per-line mappings so same-line statements (a = x; b = a;) never overwrite each other
        assignments_by_line = defaultdict(list)
        for a in enclosing_func.get("assignments", []):
            assignments_by_line[a["line"]].append(a)
        branches_by_line = defaultdict(list)
        for b in enclosing_func.get("branches", []):
            branches_by_line[b["line"]].append(b)
        calls_by_line = defaultdict(list)
        for c in enclosing_func.get("calls", []):
            calls_by_line[c["line"]].append(c)

        unlimited_depth = max_depth <= 0
        lang = self.ast_data.get("language", "")

        def _strip_str_comments(s: str) -> str:
            return re.sub(r'//.*?$|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"', "", s)

        def _branch_encloses_target(branch_line: int) -> bool:
            if not (1 <= branch_line <= len(self.raw_lines) and 1 <= target_line <= len(self.raw_lines)):
                return False
            if lang == "python":
                b_txt = self.raw_lines[branch_line - 1]
                t_txt = self.raw_lines[target_line - 1]
                b_ind = len(b_txt) - len(b_txt.lstrip(" \t"))
                t_ind = len(t_txt) - len(t_txt.lstrip(" \t"))
                if t_ind <= b_ind:
                    return False
                for chk_l in range(branch_line + 1, target_line):
                    chk_raw = self.raw_lines[chk_l - 1]
                    if chk_raw.strip() and (len(chk_raw) - len(chk_raw.lstrip(" \t"))) <= b_ind:
                        return False
                return True
            open_depth = 0
            b_clean = _strip_str_comments(self.raw_lines[branch_line - 1])
            has_brace = "{" in b_clean
            for chk_l in range(branch_line, target_line + 1):
                chk_clean = _strip_str_comments(self.raw_lines[chk_l - 1])
                open_depth += chk_clean.count("{") - chk_clean.count("}")
                if chk_l < target_line and has_brace and open_depth <= 0:
                    return False
            return open_depth > 0

        if direction in ["backward", "bidirectional"]:
            # Backward traversal from target_line down to func_start
            work_vars = set(active_vars)
            current_line = target_line - 1

            while current_line >= func_start and (unlimited_depth or len(slice_line_set) < max_depth + 1):
                # A. Check all assignment definitions on current_line in reverse order
                for assign in reversed(assignments_by_line.get(current_line, [])):
                    raw_t = str(assign.get("raw_target") or assign["target"])
                    tgt_ids = extract_identifiers(raw_t) | {assign["target"]}
                    if tgt_ids.intersection(work_vars):
                        slice_line_set.add(current_line)
                        def_use_chain.append({
                            "line": current_line,
                            "var": assign["target"],
                            "expr": assign["expr"]
                        })
                        if not assign.get("is_compound"):
                            work_vars.discard(assign["target"])
                        rhs_vars = extract_identifiers(assign["expr"])
                        work_vars.update(rhs_vars)

                # B. Check control dependencies (only branches whose block encloses target_line or shares vars)
                for branch in branches_by_line.get(current_line, []):
                    b_vars = extract_identifiers(branch["condition"])
                    if b_vars.intersection(work_vars) or _branch_encloses_target(current_line):
                        slice_line_set.add(current_line)
                        control_predicates.append({
                            "line": current_line,
                            "condition": branch["condition"],
                            "type": branch["type"]
                        })
                        work_vars.update(b_vars)

                # C. Check call sites that might define variables via out-parameters or return values
                for call in calls_by_line.get(current_line, []):
                    arg_vars = set()
                    for a in call.get("args", []):
                        arg_vars.update(extract_identifiers(a))
                    if arg_vars.intersection(work_vars):
                        slice_line_set.add(current_line)
                        work_vars.update(arg_vars)

                current_line -= 1

            # Check if any remaining work variables are function parameters
            for p_idx, p in enumerate(enclosing_func.get("parameters", [])):
                if p["name"] in work_vars or p["name"] in active_vars:
                    p_rec = dict(p)
                    p_rec["param_index"] = p_idx
                    tainted_parameters.append(p_rec)

        if direction in ["forward", "bidirectional"]:
            # Forward traversal from target_line up to func_end
            fwd_vars = set(active_vars)
            current_line = target_line + 1

            while current_line <= func_end and (unlimited_depth or len(slice_line_set) < max_depth * 2):
                for assign in assignments_by_line.get(current_line, []):
                    rhs_vars = extract_identifiers(assign["expr"])
                    if fwd_vars.intersection(rhs_vars):
                        slice_line_set.add(current_line)
                        fwd_vars.add(assign["target"])
                        def_use_chain.append({
                            "line": current_line,
                            "var": assign["target"],
                            "expr": assign["expr"]
                        })

                for call in calls_by_line.get(current_line, []):
                    for arg in call.get("args", []):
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

        interprocedural_callers = []
        if tainted_parameters:
            fn_name = enclosing_func["name"]
            param_indices = {tp["param_index"] for tp in tainted_parameters if "param_index" in tp}
            for caller_fn in self.ast_data.get("functions", []):
                if caller_fn["name"] == fn_name:
                    continue
                for call in caller_fn.get("calls", []):
                    if call["callee"].split("::")[-1].split(".")[-1] == fn_name:
                        bound_args = [call["args"][idx_p] for idx_p in sorted(param_indices) if idx_p < len(call.get("args", []))]
                        interprocedural_callers.append({
                            "caller": caller_fn["name"],
                            "file": self.file_path,
                            "line": call["line"],
                            "bound_args": bound_args,
                        })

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
            "tainted_parameters": tainted_parameters,
            "interprocedural_callers": interprocedural_callers,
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
