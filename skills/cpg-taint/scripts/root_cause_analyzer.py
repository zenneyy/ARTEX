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
from collections import deque
from typing import List, Dict, Any, Optional, Set

import networkx as nx

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from tree_sitter_engine import SemanticASTParser
from slice_extractor import ProgramSlicer

_VAR_IGNORE = {
    "if", "else", "while", "for", "switch", "return", "sizeof", "typeof",
    "NULL", "nullptr", "int", "char", "void", "size_t", "ssize_t", "uint8_t",
    "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t",
    "const", "static", "struct", "unsigned", "signed", "true", "false", "None",
}


def _extract_var_identifiers(expr: str) -> Set[str]:
    tokens = re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b", expr or "")
    return {t for t in tokens if t not in _VAR_IGNORE and not t.isdigit()}


def _discover_cpg_graph(source_file: str, explicit_path: str = "") -> str:
    if explicit_path and os.path.isfile(explicit_path):
        return os.path.abspath(explicit_path)
    env_p = (os.environ.get("ARTEX_CPG_GRAPH") or "").strip()
    if env_p and os.path.isfile(env_p):
        return os.path.abspath(env_p)
    cur = os.path.dirname(os.path.abspath(source_file))
    for _ in range(5):
        for cand_rel in (
            os.path.join(".artex_cpg", "call_graph.json"),
            os.path.join(".artex_cpg", "cpg_graph.json"),
            "cpg_graph.json",
            "call_graph.json",
        ):
            cand = os.path.join(cur, cand_rel)
            if os.path.isfile(cand):
                return os.path.abspath(cand)
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        cur = parent
    return ""


def _load_cpg_digraph(cpg_graph_path: str) -> Optional[nx.DiGraph]:
    if not cpg_graph_path or not os.path.isfile(cpg_graph_path):
        return None
    try:
        with open(cpg_graph_path, "r", encoding="utf-8", errors="replace") as f:
            doc = json.load(f)
        gdata = doc.get("graph_data", doc)
        edge_attr = "links" if "links" in gdata else "edges"
        try:
            return nx.node_link_graph(gdata, edges=edge_attr)
        except TypeError:
            return nx.node_link_graph(gdata)
    except Exception:
        return None


def _find_introducing_line_in_lines(
    lines: List[str],
    func_start: int,
    target_line: int,
    vars_to_check: List[str],
    vuln_lower: str,
) -> Optional[int]:
    if not lines or not vars_to_check:
        return None
    upper = min(len(lines), max(1, target_line))
    lower = max(1, func_start)
    if "use-after-free" in vuln_lower or "uaf" in vuln_lower or "double-free" in vuln_lower:
        for l_num in reversed(range(lower, upper)):
            line_str = lines[l_num - 1]
            for v in vars_to_check:
                if re.search(rf"\bfree\s*\(\s*{re.escape(v)}\s*\)", line_str):
                    return l_num
    elif "null" in vuln_lower or "segv" in vuln_lower:
        for l_num in reversed(range(lower, upper)):
            line_str = lines[l_num - 1]
            for v in vars_to_check:
                if re.search(rf"\b{re.escape(v)}\s*=", line_str):
                    return l_num
    else:
        for l_num in reversed(range(lower, upper)):
            line_str = lines[l_num - 1]
            for v in vars_to_check:
                if re.search(rf"\b{re.escape(v)}\s*=", line_str):
                    if any(k in line_str for k in ["strlen", "atoi", "strtoul", "strtol", "read", "recv", "fgets", "fread", "getenv", "input", "+", "*", "-", "<<"]):
                        return l_num
            # Also match direct source calls populating buffer/var in place (e.g. recv(fd, buf, ...))
            for v in vars_to_check:
                if re.search(rf"\b(?:recv|recvfrom|read|fgets|fread|scanf|sscanf)\s*\([^)]*\b{re.escape(v)}\b", line_str):
                    return l_num
    return None


class RootCauseAnalyzer:
    """
    Analyzes crash traces and source code (single-file or multi-file via cpg_graph.json)
    to localize the root cause introducing site.
    """

    def __init__(self, source_file: str, cpg_graph_path: str = ""):
        self.source_file = os.path.abspath(source_file)
        self.parser = SemanticASTParser(self.source_file)
        self.ast_data = self.parser.parse()
        self.lines = self.parser.lines
        self.slicer = ProgramSlicer(self.source_file)
        self.cpg_graph_path = _discover_cpg_graph(self.source_file, cpg_graph_path)
        self.cpg_graph = _load_cpg_digraph(self.cpg_graph_path) if self.cpg_graph_path else None

    def _locate_cpg_node(self, func_name: str, fault_line: int) -> Optional[str]:
        if self.cpg_graph is None:
            return None
        abs_src = os.path.normcase(os.path.abspath(self.source_file))
        base_src = os.path.basename(abs_src)
        best_match = None
        for node_key, ndata in self.cpg_graph.nodes(data=True):
            if ndata.get("is_external"):
                continue
            nfile = str(ndata.get("file") or "")
            n_abs = os.path.normcase(os.path.abspath(nfile)) if nfile and nfile != "external" else ""
            s_line = int(ndata.get("start_line") or 0)
            e_line = int(ndata.get("end_line") or 0)
            sym = str(ndata.get("symbol_name") or node_key.split("::")[-1])
            if n_abs == abs_src and s_line <= fault_line <= e_line:
                return node_key
            if os.path.basename(nfile) == base_src and sym == func_name:
                best_match = node_key
            elif func_name and sym == func_name and best_match is None:
                best_match = node_key
        return best_match

    def _multi_file_backward_slice(
        self,
        start_node: str,
        initial_param_names: List[str],
        initial_param_indices: List[int],
        vuln_lower: str,
        max_hops: int = 8,
    ) -> Dict[str, Any]:
        """Traverses callers/dataflow/parameters backward across cpg_graph.json."""
        G = self.cpg_graph
        if G is None or not start_node or not G.has_node(start_node):
            return {"callers": [], "dataflow": [], "parameters": [], "slices": [], "introducing_site": None}

        callers_visited: List[str] = []
        dataflow_hops: List[Dict[str, Any]] = []
        param_records: List[Dict[str, Any]] = []
        interprocedural_slices: List[Dict[str, Any]] = []
        introducing_site: Optional[Dict[str, Any]] = None

        queue = deque([(start_node, list(initial_param_names), list(initial_param_indices), 0)])
        seen_states: Set[tuple] = set()
        seen_files_cache: Dict[str, SemanticASTParser] = {}
        slicer_cache: Dict[str, ProgramSlicer] = {}

        while queue:
            callee_key, p_names, p_indices, depth = queue.popleft()
            if depth >= max_hops:
                continue
            state_sig = (callee_key, tuple(sorted(p_names)), tuple(sorted(p_indices)))
            if state_sig in seen_states:
                continue
            seen_states.add(state_sig)

            callee_node = G.nodes[callee_key]
            callee_params = callee_node.get("parameters", []) or []
            callee_file = str(callee_node.get("file") or "")

            for pn in p_names:
                param_records.append({"function": callee_key, "file": callee_file, "parameter": pn})

            for caller_key, _, edge_data in G.in_edges(callee_key, data=True):
                caller_node = G.nodes[caller_key]
                if caller_node.get("is_external"):
                    continue
                caller_file = str(caller_node.get("file") or edge_data.get("file") or "")
                call_line = int(edge_data.get("line") or 0)
                call_args = list(edge_data.get("args") or [])

                # Map callee parameter indices/names -> caller bound argument expressions
                bound_indices = set(p_indices)
                for idx, cp in enumerate(callee_params):
                    if cp.get("name") in p_names:
                        bound_indices.add(idx)

                bound_args = []
                bound_params = []
                caller_vars: List[str] = []
                for idx in sorted(bound_indices):
                    if idx < len(call_args):
                        arg_expr = str(call_args[idx])
                        bound_args.append(arg_expr)
                        if idx < len(callee_params) and callee_params[idx].get("name"):
                            bound_params.append(callee_params[idx]["name"])
                        for ident in sorted(_extract_var_identifiers(arg_expr)):
                            if ident not in caller_vars:
                                caller_vars.append(ident)
                # If no exact index mapped (e.g. missing parameter list on callee), inspect all args
                if not caller_vars and call_args:
                    for arg_expr in call_args:
                        bound_args.append(str(arg_expr))
                        for ident in sorted(_extract_var_identifiers(str(arg_expr))):
                            if ident not in caller_vars:
                                caller_vars.append(ident)

                if caller_key not in callers_visited:
                    callers_visited.append(caller_key)

                caller_slice_lines: List[int] = []
                next_param_names: List[str] = []
                next_param_indices: List[int] = []

                if caller_file and caller_file != "external" and os.path.isfile(caller_file) and call_line > 0:
                    abs_cf = os.path.abspath(caller_file)
                    if abs_cf not in slicer_cache:
                        slicer_cache[abs_cf] = ProgramSlicer(abs_cf)
                    c_slicer = slicer_cache[abs_cf]
                    combined_lines: Set[int] = set()
                    tainted_caller_params: List[Dict[str, Any]] = []

                    vars_to_slice = caller_vars or [None]
                    for cv in vars_to_slice:
                        sl = c_slicer.slice(call_line, target_var=cv, direction="backward", max_depth=0)
                        for ln in sl.get("slice_lines", []) or []:
                            combined_lines.add(ln)
                        for tp in sl.get("tainted_parameters", []) or []:
                            if tp not in tainted_caller_params:
                                tainted_caller_params.append(tp)

                    caller_slice_lines = sorted(combined_lines)
                    interprocedural_slices.append({
                        "function": caller_key,
                        "file": abs_cf,
                        "call_line": call_line,
                        "slice_lines": caller_slice_lines,
                        "slice_line_count": len(caller_slice_lines),
                    })

                    # Check caller for root-cause introducing statement
                    c_start = int(caller_node.get("start_line") or 1)
                    intro_vars = list(caller_vars)
                    for tp in tainted_caller_params:
                        if tp.get("name") and tp["name"] not in intro_vars:
                            intro_vars.append(tp["name"])
                    intro_ln = _find_introducing_line_in_lines(
                        c_slicer.raw_lines, c_start, call_line, intro_vars, vuln_lower
                    )
                    if intro_ln is not None:
                        introducing_site = {
                            "file": abs_cf,
                            "line": intro_ln,
                            "statement": c_slicer.raw_lines[intro_ln - 1].strip(),
                            "function": caller_key,
                        }

                    for tp in tainted_caller_params:
                        if tp.get("name") and tp["name"] not in next_param_names:
                            next_param_names.append(tp["name"])
                        if "param_index" in tp and tp["param_index"] not in next_param_indices:
                            next_param_indices.append(int(tp["param_index"]))
                    # Also match any remaining caller_vars directly against caller's formal parameters
                    for idx, cp in enumerate(caller_node.get("parameters", []) or []):
                        cname = cp.get("name", "")
                        if cname and cname in caller_vars and cname not in next_param_names:
                            next_param_names.append(cname)
                            if idx not in next_param_indices:
                                next_param_indices.append(idx)

                dataflow_hops.append({
                    "caller": caller_key,
                    "callee": callee_key,
                    "caller_file": os.path.abspath(caller_file) if caller_file and os.path.isfile(caller_file) else caller_file,
                    "callee_file": os.path.abspath(callee_file) if callee_file and os.path.isfile(callee_file) else callee_file,
                    "call_line": call_line,
                    "bound_args": bound_args,
                    "bound_params": bound_params,
                    "caller_vars": caller_vars,
                    "slice_lines": caller_slice_lines,
                })

                if next_param_names or next_param_indices:
                    queue.append((caller_key, next_param_names, next_param_indices, depth + 1))

        return {
            "callers": callers_visited,
            "dataflow": dataflow_hops,
            "parameters": param_records,
            "slices": interprocedural_slices,
            "introducing_site": introducing_site,
        }

    def analyze(self, fault_line: int, vuln_class: str = "", fault_var: str = "") -> Dict[str, Any]:
        """
        Executes backward slicing (single-file + multi-file across cpg_graph.json)
        and localizes the root cause introducing site.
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
            for iv in sorted(_extract_var_identifiers(arr_match.group(2))):
                _add_var(iv)
            _add_var(arr_match.group(1))

        # Detect memory functions: memcpy(dst, src, len) (prioritize len/src args over dst)
        call_match = re.search(r"(memcpy|memmove|strncpy|strcpy|sprintf|snprintf)\s*\(([^)]+)\)", target_line_text)
        if call_match:
            args = [a.strip() for a in call_match.group(2).split(",")]
            for a in reversed(args):
                for av in sorted(_extract_var_identifiers(a)):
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
        enclosing_fn = None
        for fn in self.ast_data.get("functions", []):
            if fn.get("start_line", 0) <= fault_line <= fn.get("end_line", 0):
                func_start = max(1, int(fn["start_line"]))
                enclosing_fn = fn
                break

        # 2. Compute backward slice from fault line using deterministic primary variable
        primary_var = ordered_vars[0] if ordered_vars else None
        slice_result = self.slicer.slice(fault_line, target_var=primary_var, direction="backward")
        slice_lines = slice_result.get("slice_lines", [])

        # 3. Locate Root Cause Introducing Site within enclosing function first
        root_cause_file = self.source_file
        root_cause_line = fault_line
        remediation_recipe = "BOUNDS_CLAMP"
        vuln_lower = vuln_class.lower()

        if "use-after-free" in vuln_lower or "uaf" in vuln_lower or "double-free" in vuln_lower:
            remediation_recipe = "POINTER_NULLING"
        elif "null" in vuln_lower or "segv" in vuln_lower:
            remediation_recipe = "NULL_GUARD"
        elif "integer" in vuln_lower:
            remediation_recipe = "INTEGER_RANGE_CHECK"

        local_intro = _find_introducing_line_in_lines(
            self.lines, func_start, fault_line, ordered_vars, vuln_lower
        )
        if local_intro is not None:
            root_cause_line = local_intro
            introducing_stmt = self.lines[root_cause_line - 1].strip()
        else:
            introducing_stmt = target_line_text

        # 4. Multi-file backward slicing across cpg_graph.json (callers / dataflow / parameters)
        multi_file_info = {"callers": [], "dataflow": [], "parameters": [], "slices": [], "introducing_site": None}
        if self.cpg_graph is not None:
            fn_name = (enclosing_fn or {}).get("name") or slice_result.get("target_function") or ""
            cpg_node = self._locate_cpg_node(fn_name, fault_line)
            tainted_params = list(slice_result.get("tainted_parameters") or [])
            p_names = [tp["name"] for tp in tainted_params if tp.get("name")]
            p_indices = [int(tp["param_index"]) for tp in tainted_params if "param_index" in tp]

            # Also match ordered_vars directly against enclosing function/CPG node parameters
            node_params = (self.cpg_graph.nodes[cpg_node].get("parameters", []) if cpg_node else []) or (
                (enclosing_fn or {}).get("parameters", [])
            )
            for idx, np_item in enumerate(node_params):
                pname = np_item.get("name", "")
                if pname and (pname in ordered_vars or not p_names):
                    if pname not in p_names:
                        p_names.append(pname)
                    if idx not in p_indices:
                        p_indices.append(idx)

            if cpg_node and (p_names or p_indices):
                multi_file_info = self._multi_file_backward_slice(
                    cpg_node, p_names, p_indices, vuln_lower
                )
                if multi_file_info.get("introducing_site") is not None:
                    isite = multi_file_info["introducing_site"]
                    root_cause_file = isite["file"]
                    root_cause_line = isite["line"]
                    introducing_stmt = isite["statement"]

        is_interproc = bool(multi_file_info["dataflow"]) or len(slice_lines) > 5

        report = {
            "status": "success",
            "source_file": self.source_file,
            "fault_location": {
                "file": self.source_file,
                "line": fault_line,
                "statement": target_line_text
            },
            "root_cause_location": {
                "file": root_cause_file,
                "line": root_cause_line,
                "statement": introducing_stmt
            },
            "tainted_variables": sorted(list(tainted_vars)),
            "remediation_recipe": remediation_recipe,
            "slice_line_count": len(slice_lines),
            "slice_lines": slice_lines,
            "is_interprocedural": is_interproc,
            "callers": multi_file_info["callers"],
            "dataflow": multi_file_info["dataflow"],
            "parameters": multi_file_info["parameters"],
            "interprocedural_slices": multi_file_info["slices"],
        }
        if self.cpg_graph_path:
            report["cpg_graph_used"] = self.cpg_graph_path
        return report


def main():
    parser = argparse.ArgumentParser(description="ARTEX Backward Slicing Root Cause Engine")
    parser.add_argument("--source-file", required=True, help="Path to vulnerable source file")
    parser.add_argument("--line", type=int, required=True, help="Crash fault line number (1-indexed)")
    parser.add_argument("--vuln-class", default="heap-buffer-overflow", help="Vulnerability classification")
    parser.add_argument("--variable", default="", help="Optional variable name involved in crash")
    parser.add_argument("--cpg-graph", "--call-graph", dest="cpg_graph", default="", help="Optional path to cpg_graph.json / call_graph.json for multi-file backward slicing")
    args = parser.parse_args()

    analyzer = RootCauseAnalyzer(args.source_file, cpg_graph_path=args.cpg_graph)
    report = analyzer.analyze(args.line, args.vuln_class, args.variable)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
