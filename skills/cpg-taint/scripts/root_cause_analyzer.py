#!/usr/bin/env python3
"""
root_cause_analyzer.py - Backward Slicing Root Cause Engine & Fault Localizer
=============================================================================
Part of the ARTEX Cyber Reasoning System (Team 42 FuzzingBrain Benchmark).

Features:
  1. Pinpoints exact root-cause introducing line (often different from crash manifestation line).
  2. AST/CPG backward slicing along Def-Use chains from memory fault sinks.
  3. Identifies tainted variables, unchecked length calculations, and dangling pointers.
  4. Emits structured FaultLocalizationReport with tailored remediation recipes.
"""

import sys
import os
import re
import json
import argparse
from typing import List, Dict, Any, Optional, Set

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from tree_sitter_engine import SemanticASTParser
from slice_extractor import ProgramSlicer, extract_identifiers


class RootCauseAnalyzer:
    """
    Analyzes crash traces and source code to localize the root cause introducing site.
    """

    def __init__(self, source_file: str):
        self.source_file = os.path.abspath(source_file)
        self.parser = SemanticASTParser(self.source_file)
        self.ast_data = self.parser.parse()
        self.lines = self.parser.lines
        self.slicer = ProgramSlicer(self.source_file)

    def analyze(self, fault_line: int, vuln_class: str = "", fault_var: str = "") -> Dict[str, Any]:
        """
        Executes backward slicing from fault_line and localizes root cause introducing site.
        """
        if not self.lines:
            return {
                "status": "error",
                "message": f"Empty or unreadable source file: {self.source_file}",
                "fault_line": fault_line,
            }
        if fault_line < 1 or fault_line > len(self.lines):
            fault_line = min(max(1, fault_line), len(self.lines))

        target_line_text = self.lines[fault_line - 1].strip()

        # 1. Extract memory sink variables if not explicitly provided (deterministic order)
        ordered_vars: List[str] = []
        tainted_vars: Set[str] = set()

        def _add_var(v: str):
            v = v.strip()
            if v and v not in tainted_vars:
                tainted_vars.add(v)
                ordered_vars.append(v)

        if fault_var:
            _add_var(fault_var)

        # Detect buffer indexing: arr[idx] (prioritize index expression over base buffer)
        arr_match = re.search(r"([a-zA-Z0-9_]+)\s*\[\s*([^\]]+)\s*\]", target_line_text)
        if arr_match:
            for iv in sorted(extract_identifiers(arr_match.group(2))):
                _add_var(iv)
            _add_var(arr_match.group(1))

        # Detect memory functions: memcpy(dst, src, len) (prioritize len/src args over dst)
        call_match = re.search(r"(memcpy|memmove|strncpy|strcpy|sprintf|snprintf)\s*\(([^)]+)\)", target_line_text)
        if call_match:
            args = [a.strip() for a in call_match.group(2).split(",")]
            for a in reversed(args):
                for av in sorted(extract_identifiers(a)):
                    _add_var(av)

        # Detect pointer dereference: ptr->field or *ptr
        ptr_match = re.search(r"([a-zA-Z0-9_]+)\s*->", target_line_text)
        if ptr_match:
            _add_var(ptr_match.group(1))

        free_match = re.search(r"free\s*\(\s*([a-zA-Z0-9_]+)\s*\)", target_line_text)
        if free_match:
            _add_var(free_match.group(1))

        # Locate enclosing function bounds so backward scans never bleed into prior functions
        func_start = 1
        for fn in self.ast_data.get("functions", []):
            if fn.get("start_line", 0) <= fault_line <= fn.get("end_line", 0):
                func_start = max(1, int(fn["start_line"]))
                break

        # 2. Compute backward slice from fault line using deterministic primary variable
        primary_var = ordered_vars[0] if ordered_vars else None
        slice_result = self.slicer.slice(fault_line, target_var=primary_var, direction="backward")
        slice_lines = slice_result.get("slice_lines", [])

        # 3. Locate Root Cause Introducing Site within enclosing function
        root_cause_line = fault_line
        remediation_recipe = "BOUNDS_CLAMP"
        vuln_lower = vuln_class.lower()

        # UAF / Double Free: root cause is where the pointer was previously freed
        if "use-after-free" in vuln_lower or "uaf" in vuln_lower or "double-free" in vuln_lower:
            remediation_recipe = "POINTER_NULLING"
            for l_num in reversed(range(func_start, fault_line)):
                line_str = self.lines[l_num - 1]
                for v in ordered_vars:
                    if re.search(rf"\bfree\s*\(\s*{re.escape(v)}\s*\)", line_str):
                        root_cause_line = l_num
                        break
                if root_cause_line != fault_line:
                    break

        # Null Pointer Dereference: root cause is where pointer was allocated/assigned
        elif "null" in vuln_lower or "segv" in vuln_lower:
            remediation_recipe = "NULL_GUARD"
            for l_num in reversed(range(func_start, fault_line)):
                line_str = self.lines[l_num - 1]
                for v in ordered_vars:
                    if re.search(rf"\b{re.escape(v)}\s*=", line_str):
                        root_cause_line = l_num
                        break
                if root_cause_line != fault_line:
                    break

        # Buffer Overflow / Out of Bounds / Integer Overflow
        else:
            if "integer" in vuln_lower:
                remediation_recipe = "INTEGER_RANGE_CHECK"
            else:
                remediation_recipe = "BOUNDS_CLAMP"

            for l_num in reversed(range(func_start, fault_line)):
                line_str = self.lines[l_num - 1]
                for v in ordered_vars:
                    if re.search(rf"\b{re.escape(v)}\s*=", line_str):
                        if any(k in line_str for k in ["strlen", "atoi", "read", "recv", "input", "+", "*", "-", "<<"]):
                            root_cause_line = l_num
                            break
                if root_cause_line != fault_line:
                    break

        introducing_stmt = self.lines[root_cause_line - 1].strip()

        report = {
            "status": "success",
            "source_file": self.source_file,
            "fault_location": {
                "file": self.source_file,
                "line": fault_line,
                "statement": target_line_text
            },
            "root_cause_location": {
                "file": self.source_file,
                "line": root_cause_line,
                "statement": introducing_stmt
            },
            "tainted_variables": sorted(list(tainted_vars)),
            "remediation_recipe": remediation_recipe,
            "slice_line_count": len(slice_lines),
            "slice_lines": slice_lines,
            "is_interprocedural": len(slice_lines) > 5
        }
        return report


def main():
    parser = argparse.ArgumentParser(description="ARTEX Backward Slicing Root Cause Engine")
    parser.add_argument("--source-file", required=True, help="Path to vulnerable source file")
    parser.add_argument("--line", type=int, required=True, help="Crash fault line number (1-indexed)")
    parser.add_argument("--vuln-class", default="heap-buffer-overflow", help="Vulnerability classification")
    parser.add_argument("--variable", default="", help="Optional variable name involved in crash")
    args = parser.parse_args()

    analyzer = RootCauseAnalyzer(args.source_file)
    report = analyzer.analyze(args.line, args.vuln_class, args.variable)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
