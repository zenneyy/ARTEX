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
import shutil
import struct
import argparse
import subprocess
import networkx as nx


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _is_constant_arg_expr(expr: str) -> bool:
    s = (expr or "").strip()
    if not s:
        return True
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return True
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?[uUlLfF]*|NULL|nullptr|true|false|True|False|None)", s):
        return True
    return False


def _match_sink_key(node: str, sink_lookup: dict) -> str:
    if node in sink_lookup:
        return node
    no_file = node.split("::")[-1]
    if no_file in sink_lookup:
        return no_file
    dotted = no_file.split("->")[-1]
    if dotted in sink_lookup:
        return dotted
    short = dotted.split(".")[-1]
    if short in sink_lookup:
        return short
    return ""


def _calls_external_source(G: nx.DiGraph, func_name: str, source_set: set) -> bool:
    for succ in G.successors(func_name):
        short_s = succ.split("::")[-1].split("->")[-1]
        leaf_s = short_s.split(".")[-1]
        if succ in source_set or short_s in source_set or leaf_s in source_set:
            return True
    return False


def is_source_function(G: nx.DiGraph, func_name: str, node_data: dict) -> bool:
    source_set = set(SOURCES_TAXONOMY)
    short_n = func_name.split("::")[-1]
    if func_name in source_set or short_n in source_set:
        return True
    if node_data.get("is_entrypoint"):
        return True
    # Any defined function that directly invokes an external I/O source (recv/fgets/getenv/request.*)
    # originates tainted data in the call graph (since I/O calls are out_degree==0 leaves).
    if not node_data.get("is_external") and _calls_external_source(G, func_name, source_set):
        return True
    # If parameters include argv, buffer, or raw data, when it has no callers in project (external interface)
    if G.in_degree(func_name) == 0:
        params = node_data.get("parameters", [])
        for p in params:
            p_name = p.get("name", "").lower()
            if "data" in p_name or "buf" in p_name or "packet" in p_name or "payload" in p_name or "argv" in p_name:
                return True
    return False


def _extract_source_origin_vars(G: nx.DiGraph, src: str, source_set: set) -> set:
    origin_vars = {p.get("name", "") for p in G.nodes[src].get("parameters", []) if p.get("name")}
    for succ in G.successors(src):
        short_s = succ.split("::")[-1].split("->")[-1]
        leaf_s = short_s.split(".")[-1]
        if succ in source_set or short_s in source_set or leaf_s in source_set:
            edata = G.get_edge_data(src, succ, default={})
            for a in edata.get("args", []) or []:
                for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", str(a)):
                    if not ident.isdigit() and ident not in ("NULL", "nullptr", "stdin"):
                        origin_vars.add(ident)
    for assign in G.nodes[src].get("assignments", []) or []:
        cex = str(assign.get("expr", ""))
        if any(src_api in cex for src_api in source_set) and assign.get("target"):
            origin_vars.add(assign["target"])
    src_file = G.nodes[src].get("file", "")
    s_line = int(G.nodes[src].get("start_line") or 0)
    e_line = int(G.nodes[src].get("end_line") or 0)
    if src_file and os.path.isfile(src_file) and s_line > 0 and e_line >= s_line:
        try:
            with open(src_file, "r", encoding="utf-8", errors="replace") as sf:
                lines = sf.readlines()
            assign_re = re.compile(
                r"^\s*(?:(?:const|let|var|auto|static|unsigned|signed|struct)\s+)*"
                r"(?:[A-Za-z_][A-Za-z0-9_<>\[\]]*(?:\s*\*+\s*|\s+))?"
                r"([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)(?!=)\s*(.+)"
            )
            for ln in lines[s_line - 1:e_line]:
                am = assign_re.match(ln)
                if am and any(src_api in am.group(2) for src_api in source_set):
                    origin_vars.add(am.group(1))
        except Exception:
            pass
    return origin_vars or {"*"}


_IDENT_IGNORE = {
    "if", "else", "while", "for", "switch", "return", "sizeof", "typeof",
    "NULL", "nullptr", "true", "false", "True", "False", "None", "const",
    "int", "char", "void", "size_t", "uint8_t", "uint32_t", "uint64_t",
}


def _extract_idents(expr: str) -> set[str]:
    return {
        tok for tok in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", expr or "")
        if tok not in _IDENT_IGNORE and not tok.isdigit()
    }


def _extract_sanitizer_arg_idents(stmt: str) -> set[str]:
    """Extracts variable identifiers passed directly into sanitizer calls inside stmt."""
    vars_found: set[str] = set()
    for m in SANITIZERS_REGEX.finditer(stmt or ""):
        rest = stmt[m.end():]
        paren_pos = rest.find("(")
        if paren_pos < 0 or paren_pos > 16:
            continue
        idx = m.end() + paren_pos + 1
        depth = 1
        buf = []
        while idx < len(stmt) and depth > 0:
            ch = stmt[idx]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            buf.append(ch)
            idx += 1
        vars_found.update(_extract_idents("".join(buf)))
    return vars_found


def _is_expr_wrapped_by_sanitizer(expr: str, unsanitized_vars: set[str]) -> bool:
    """Returns True only if expr sanitizes its arguments and leaks no unsanitized tainted vars outside."""
    s = (expr or "").strip()
    if not s or not SANITIZERS_REGEX.search(s):
        return False
    # Strip sanitizer call invocations `san_fn(...)` and verify no unsanitized vars remain exposed
    out = []
    i = 0
    while i < len(s):
        m = SANITIZERS_REGEX.search(s, i)
        if not m:
            out.append(s[i:])
            break
        out.append(s[i:m.start()])
        j = m.end()
        while j < len(s) and s[j].isspace():
            j += 1
        if j < len(s) and s[j] == "(":
            depth = 1
            j += 1
            while j < len(s) and depth > 0:
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                j += 1
            i = j
        else:
            out.append(m.group(0))
            i = m.end()
    outside = "".join(out)
    outside_ids = _extract_idents(outside)
    if "*" in unsanitized_vars:
        # If there are extra exposed variables outside the sanitizer call, taint may still leak
        return len(outside_ids) == 0
    return not bool(outside_ids.intersection(unsanitized_vars))


def _is_early_exit_body(lines_slice: list[str]) -> bool:
    joined = " ".join(ln.strip() for ln in lines_slice)
    return bool(re.search(r"\b(return|exit|_exit|abort|throw|goto)\b", joined))


def _analyze_caller_dominating_sanitizers(
    caller_node: dict,
    hop_line: int,
    initial_tainted: set[str],
    initial_sanitized: set[str],
    source_set: set[str],
) -> tuple[set[str], set[str]]:
    """
    Performs variable- and dominator-aware def-use & sanitizer analysis inside caller up to hop_line.
    Sanitizing an unrelated variable or sanitizing inside a non-dominating branch does NOT
    suppress real tainted flows on another variable.
    """
    tainted = set(initial_tainted)
    sanitized = set(initial_sanitized)

    caller_file = caller_node.get("file", "")
    start_line = int(caller_node.get("start_line") or 0)
    end_line = int(caller_node.get("end_line") or 0)

    assign_re = re.compile(
        r"^\s*(?:(?:const|let|var|auto|static|unsigned|signed|struct)\s+)*"
        r"(?:[A-Za-z_][A-Za-z0-9_<>\[\]]*(?:\s*\*+\s*|\s+))?"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)(?!=)\s*(.+?);?\s*$"
    )
    if_re = re.compile(r"^\s*(?:else\s+)?if\s*\((.+)\)")

    # Prefer full source-line dominator analysis when file is present on disk
    if caller_file and caller_file != "external" and os.path.isfile(caller_file) and start_line > 0 and hop_line >= start_line:
        try:
            with open(caller_file, "r", encoding="utf-8", errors="replace") as f:
                all_lines = f.readlines()
            upper = min(len(all_lines), end_line if end_line >= hop_line else hop_line)
            func_lines = all_lines[start_line - 1:upper]
            is_python = caller_file.lower().endswith(".py")

            # Precompute which lines dominate hop_line using scope nesting:
            # A statement at L dominates hop_line iff L < hop_line and every block opened at/before L
            # either also encloses hop_line OR is a dominating early-exit guard.
            dominating_lines: set[int] = set()
            guard_sanitized_vars: dict[int, set[str]] = {}

            if is_python:
                base_ind = len(func_lines[0]) - len(func_lines[0].lstrip(" \t")) if func_lines else 0
                hop_rel = hop_line - start_line
                # Track indent levels active at hop_line
                active_indents = [base_ind]
                # Walk backward or compute block spans [b_start, b_end]
                block_spans = []
                stack = []  # [(rel_idx, indent, header_line)]
                for r_idx, raw_ln in enumerate(func_lines):
                    st = raw_ln.strip()
                    if not st or st.startswith("#"):
                        continue
                    ind = len(raw_ln) - len(raw_ln.lstrip(" \t"))
                    while stack and ind <= stack[-1][1]:
                        b_s, b_ind, hdr = stack.pop()
                        block_spans.append((b_s, r_idx - 1, b_ind, hdr))
                    if st.endswith(":") and re.match(r"^(?:if|elif|else|with|try|for|while)\b", st):
                        stack.append((r_idx, ind, st))
                while stack:
                    b_s, b_ind, hdr = stack.pop()
                    block_spans.append((b_s, len(func_lines) - 1, b_ind, hdr))

                for r_idx in range(0, min(len(func_lines), hop_rel)):
                    ln_num = start_line + r_idx
                    # Check if r_idx is inside a block that already closed before hop_rel
                    enclosing_closed = [
                        (bs, be, hdr) for (bs, be, _bi, hdr) in block_spans
                        if bs <= r_idx <= be and be < hop_rel
                    ]
                    if not enclosing_closed:
                        dominating_lines.add(ln_num)
                for bs, be, _bi, hdr in block_spans:
                    if bs < hop_rel <= be and SANITIZERS_REGEX.search(hdr) and not hdr.lstrip().startswith(("if not ", "elif not ")):
                        guard_sanitized_vars[start_line + bs] = _extract_sanitizer_arg_idents(hdr)
                    elif bs <= be < hop_rel and SANITIZERS_REGEX.search(hdr) and ("not " in hdr):
                        if _is_early_exit_body(func_lines[bs + 1:be + 1]):
                            guard_sanitized_vars[start_line + be] = _extract_sanitizer_arg_idents(hdr)
            else:
                # C/C++/Java/Go/JS/Rust brace-based block span calculation
                hop_rel = hop_line - start_line
                block_spans = []
                brace_stack = []  # [(open_rel_idx, header_text)]
                for r_idx, raw_ln in enumerate(func_lines):
                    clean_ln = re.sub(r'//.*?$|/\*.*?\*/|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"', "", raw_ln)
                    for ch in clean_ln:
                        if ch == "{":
                            brace_stack.append((r_idx, raw_ln.strip()))
                        elif ch == "}":
                            if brace_stack:
                                o_idx, hdr = brace_stack.pop()
                                block_spans.append((o_idx, r_idx, hdr))
                while brace_stack:
                    o_idx, hdr = brace_stack.pop()
                    block_spans.append((o_idx, len(func_lines) - 1, hdr))

                # Function-body outer brace is typically block_spans containing (0..end)
                outer_open = min((bs for (bs, be, _h) in block_spans if bs <= 2 and be >= hop_rel), default=0)
                for r_idx in range(0, min(len(func_lines), hop_rel)):
                    ln_num = start_line + r_idx
                    closed_before_hop = [
                        (bs, be, hdr) for (bs, be, hdr) in block_spans
                        if bs > outer_open and bs <= r_idx <= be and be < hop_rel
                    ]
                    if not closed_before_hop:
                        dominating_lines.add(ln_num)

                # Positive enclosing `if (is_safe(x)) { ... }` or early-exit `if (!is_safe(x)) { return; }`
                for bs, be, hdr in block_spans:
                    if bs <= outer_open:
                        continue
                    im = if_re.match(hdr)
                    if not im:
                        continue
                    cond = im.group(1)
                    if not SANITIZERS_REGEX.search(cond):
                        continue
                    negated = cond.lstrip().startswith("!") or "== 0" in cond or "== false" in cond.lower()
                    if not negated and bs < hop_rel <= be:
                        guard_sanitized_vars[start_line + bs] = _extract_sanitizer_arg_idents(cond)
                    elif negated and be < hop_rel:
                        if _is_early_exit_body(func_lines[bs:be + 1]):
                            guard_sanitized_vars[start_line + be] = _extract_sanitizer_arg_idents(cond)
                # Also handle single-line `if (!is_safe(x)) return;` without braces
                for r_idx in range(0, min(len(func_lines), hop_rel)):
                    st = func_lines[r_idx].strip()
                    if re.match(r"^\s*if\s*\([^)]*!\s*[^)]*\)\s*(return|exit|abort|goto|throw)\b", st) and SANITIZERS_REGEX.search(st):
                        guard_sanitized_vars[start_line + r_idx] = _extract_sanitizer_arg_idents(st)

            for r_idx in range(0, min(len(func_lines), hop_rel)):
                ln_num = start_line + r_idx
                if ln_num in guard_sanitized_vars:
                    for gv in guard_sanitized_vars[ln_num]:
                        tainted.discard(gv)
                        sanitized.add(gv)
                if ln_num not in dominating_lines:
                    continue
                raw_ln = func_lines[r_idx].strip()
                if not raw_ln or raw_ln.startswith(("//", "#", "/*", "*")):
                    continue
                am = assign_re.match(raw_ln)
                if am:
                    lhs, rhs = am.group(1).strip(), am.group(2).strip()
                    if SANITIZERS_REGEX.search(rhs) and _is_expr_wrapped_by_sanitizer(rhs, tainted):
                        tainted.discard(lhs)
                        sanitized.add(lhs)
                        continue
                    rhs_ids = _extract_idents(rhs)
                    if any(src_api in rhs for src_api in source_set) or (
                        "*" in tainted and rhs_ids
                    ) or rhs_ids.intersection(tainted):
                        tainted.add(lhs)
                        sanitized.discard(lhs)
                    elif not rhs_ids.intersection(tainted):
                        tainted.discard(lhs)
                elif SANITIZERS_REGEX.search(raw_ln) and not re.match(r"^\s*(?:else\s+)?if\b", raw_ln):
                    # Standalone sanitizer call e.g. bounds_check(len);
                    for sv in _extract_sanitizer_arg_idents(raw_ln):
                        tainted.discard(sv)
                        sanitized.add(sv)
            return tainted, sanitized
        except Exception:
            pass

    # Fallback: metadata-only def-use & sanitizer tracking from AST assignments
    assigns = sorted(caller_node.get("assignments", []) or [], key=lambda a: int(a.get("line") or 0))
    for assign in assigns:
        aline = int(assign.get("line") or 0)
        if hop_line > 0 and aline > hop_line:
            continue
        tgt = str(assign.get("target") or "").strip()
        expr_s = str(assign.get("expr") or "")
        if not tgt:
            continue
        if SANITIZERS_REGEX.search(expr_s) and _is_expr_wrapped_by_sanitizer(expr_s, tainted):
            tainted.discard(tgt)
            sanitized.add(tgt)
        elif any(src_api in expr_s for src_api in source_set) or (
            "*" not in tainted and any(re.search(r"\b" + re.escape(tv) + r"\b", expr_s) for tv in tainted)
        ):
            tainted.add(tgt)
            sanitized.discard(tgt)
    return tainted, sanitized


def trace_interprocedural_paths(G: nx.DiGraph, sink_class_filter: str = "") -> list:
    """Finds all directed dataflow paths from sources to sinks."""
    sink_lookup = build_sink_lookup()
    source_set = set(SOURCES_TAXONOMY)

    # 1. Identify all source nodes and sink nodes
    source_nodes = []
    sink_nodes = []

    for node, data in G.nodes(data=True):
        if is_source_function(G, node, data):
            source_nodes.append(node)
        sink_key = _match_sink_key(node, sink_lookup)
        if sink_key:
            vuln_class = sink_lookup[sink_key]
            if not sink_class_filter or vuln_class == sink_class_filter:
                sink_nodes.append((node, vuln_class))

    candidates = []
    seen_chains = set()

    # 2. For each source and sink, find reachability
    for src in source_nodes:
        for sink_func, vuln_class in sink_nodes:
            if src == sink_func or not nx.has_path(G, src, sink_func):
                continue

            # Retrieve simple paths up to deeper cutoff length 16 for multi-hop call chains
            try:
                paths = list(nx.all_simple_paths(G, src, sink_func, cutoff=16))
            except Exception:
                paths = []

            for path in paths:
                chain_key = "->".join(path)
                if chain_key in seen_chains:
                    continue
                seen_chains.add(chain_key)

                # Trace detailed hop information + variable- & dominator-aware sanitizer validation
                call_trace = []
                caller_tainted_params = _extract_source_origin_vars(G, src, source_set)
                caller_sanitized_params: set[str] = set()
                path_sanitized = False
                taint_broken = False

                for i in range(len(path) - 1):
                    caller = path[i]
                    callee = path[i + 1]
                    edge_data = G.get_edge_data(caller, callee, default={})
                    caller_node = G.nodes[caller] if caller in G.nodes else {}

                    hop_file = edge_data.get("file", "")
                    hop_line = int(edge_data.get("line") or 0)
                    hop_args = edge_data.get("args", [])
                    raw_call = edge_data.get("raw_call", "")

                    # Variable- and dominator-aware intra-procedural def-use & sanitizer validation
                    caller_tainted_params, caller_sanitized_params = _analyze_caller_dominating_sanitizers(
                        caller_node,
                        hop_line,
                        caller_tainted_params,
                        caller_sanitized_params,
                        source_set,
                    )

                    # Reject constant-only calls (e.g. helper("const_literal")) from carrying taint forward
                    if hop_args and all(_is_constant_arg_expr(a) for a in hop_args):
                        taint_broken = True
                        break

                    # Map tainted vs sanitized arguments at caller into callee's formal parameter names by index
                    callee_params = G.nodes[callee].get("parameters", []) if callee in G.nodes else []
                    bound_params = []
                    bound_sanitized_params = []
                    any_tainted_arg = False
                    any_sanitized_arg = False

                    for arg_idx, arg_expr in enumerate(hop_args):
                        if _is_constant_arg_expr(arg_expr):
                            continue
                        arg_s = str(arg_expr)
                        arg_ids = _extract_idents(arg_s)
                        if _is_expr_wrapped_by_sanitizer(arg_s, caller_tainted_params):
                            any_sanitized_arg = True
                            if arg_idx < len(callee_params) and callee_params[arg_idx].get("name"):
                                bound_sanitized_params.append(callee_params[arg_idx]["name"])
                            continue

                        tainted_hit = False
                        if "*" in caller_tainted_params:
                            # If '*' is active, exclude args that ONLY reference sanitized vars
                            if not arg_ids or not arg_ids.issubset(caller_sanitized_params):
                                tainted_hit = True
                        else:
                            tainted_hit = bool(arg_ids.intersection(caller_tainted_params))

                        if tainted_hit:
                            any_tainted_arg = True
                            if arg_idx < len(callee_params):
                                cname = callee_params[arg_idx].get("name", "")
                                if cname:
                                    bound_params.append(cname)
                        elif arg_ids.intersection(caller_sanitized_params):
                            any_sanitized_arg = True
                            if arg_idx < len(callee_params):
                                cname = callee_params[arg_idx].get("name", "")
                                if cname:
                                    bound_sanitized_params.append(cname)

                    if hop_args:
                        if not any_tainted_arg and any_sanitized_arg:
                            # Every tainted value flowing through this call was sanitized
                            path_sanitized = True
                        elif not any_tainted_arg and "*" not in caller_tainted_params:
                            taint_broken = True
                            break
                        elif any_tainted_arg:
                            # At least one unsanitized tainted argument flows forward
                            path_sanitized = False
                    else:
                        # No explicit args captured; check if caller still has any unsanitized tainted vars
                        if not caller_tainted_params and caller_sanitized_params:
                            path_sanitized = True

                    if bound_params or bound_sanitized_params:
                        caller_tainted_params = set(bound_params)
                        caller_sanitized_params = set(bound_sanitized_params)

                    call_trace.append({
                        "caller": caller,
                        "callee": callee,
                        "file": hop_file,
                        "line": hop_line,
                        "args": hop_args,
                        "bound_params": bound_params,
                        "bound_sanitized_params": bound_sanitized_params,
                        "raw_call": raw_call
                    })

                if taint_broken or not call_trace:
                    continue

                is_sanitized = path_sanitized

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
                    "sanitization_details": {
                        "sanitized_vars": sorted(caller_sanitized_params),
                        "unsanitized_vars": sorted(caller_tainted_params),
                    },
                    "exploitability_score": score
                })

    # Sort candidates by score descending
    candidates.sort(key=lambda x: x["exploitability_score"], reverse=True)
    return candidates


def _elf_base_vaddr(binary_path: str) -> tuple[int, bool]:
    """Reads ELF e_type and lowest PT_LOAD p_vaddr so ET_EXEC vs ET_DYN RVAs are computed accurately."""
    try:
        with open(binary_path, "rb") as bf:
            hdr = bf.read(64)
        if len(hdr) < 56 or hdr[:4] != b"\x7fELF":
            return 0, False
        ei_class = hdr[4]
        endian = "<" if hdr[5] == 1 else ">"
        e_type = struct.unpack_from(f"{endian}H", hdr, 16)[0]
        is_pie = (e_type == 3)
        if ei_class == 2:  # ELF64
            e_phoff = struct.unpack_from(f"{endian}Q", hdr, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", hdr, 54)
            vaddrs = []
            with open(binary_path, "rb") as bf:
                bf.seek(e_phoff)
                for _ in range(min(e_phnum, 64)):
                    ph = bf.read(e_phentsize)
                    if len(ph) < 24:
                        break
                    p_type = struct.unpack_from(f"{endian}I", ph, 0)[0]
                    if p_type == 1:  # PT_LOAD
                        p_vaddr = struct.unpack_from(f"{endian}Q", ph, 16)[0]
                        vaddrs.append(p_vaddr)
            return (min(vaddrs) if vaddrs else 0), is_pie
        elif ei_class == 1:  # ELF32
            e_phoff = struct.unpack_from(f"{endian}I", hdr, 28)[0]
            e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", hdr, 42)
            vaddrs = []
            with open(binary_path, "rb") as bf:
                bf.seek(e_phoff)
                for _ in range(min(e_phnum, 64)):
                    ph = bf.read(e_phentsize)
                    if len(ph) < 16:
                        break
                    p_type = struct.unpack_from(f"{endian}I", ph, 0)[0]
                    if p_type == 1:
                        p_vaddr = struct.unpack_from(f"{endian}I", ph, 8)[0]
                        vaddrs.append(p_vaddr)
            return (min(vaddrs) if vaddrs else 0), is_pie
    except Exception:
        pass
    return 0, False


def _load_elf_symbols(binary_path: str) -> dict:
    """Extracts defined function symbol addresses from ELF binary via nm / readelf."""
    syms = {}
    nm = shutil.which("nm")
    if nm:
        try:
            res = subprocess.run(
                [nm, "-n", "--defined-only", binary_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(15.0),
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and parts[1] in ("T", "t", "W", "w"):
                        try:
                            syms[parts[2]] = int(parts[0], 16)
                        except ValueError:
                            pass
        except Exception:
            pass
    if not syms:
        readelf = shutil.which("readelf")
        if readelf:
            try:
                res = subprocess.run(
                    [readelf, "-Ws", binary_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=_scaled_timeout(15.0),
                )
                if res.returncode == 0:
                    for line in res.stdout.splitlines():
                        m = re.match(r"^\s*\d+:\s+([0-9a-fA-F]+)\s+\d+\s+FUNC\s+\w+\s+\w+\s+\d+\s+(\S+)", line)
                        if m:
                            addr = int(m.group(1), 16)
                            if addr > 0:
                                syms[m.group(2).split("@")[0]] = addr
            except Exception:
                pass
    return syms


def _load_dwarf_line_map(binary_path: str) -> dict:
    """Maps (basename, line_no) -> list of ELF addresses when DWARF debug_line is present."""
    line_map = {}
    objdump = shutil.which("objdump")
    if not objdump:
        return line_map
    try:
        res = subprocess.run(
            [objdump, "--dwarf=decodedline", binary_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_scaled_timeout(20.0),
        )
        if res.returncode == 0:
            cur_file = ""
            for line in res.stdout.splitlines():
                ls = line.strip()
                if not ls:
                    continue
                if ls.endswith(":") and not ls.startswith("0x"):
                    cur_file = os.path.basename(ls[:-1].strip())
                    continue
                m = re.match(r"^(\S+)\s+(\d+)\s+(0x[0-9a-fA-F]+)", ls)
                if m:
                    fn_base = os.path.basename(m.group(1))
                    ln = int(m.group(2))
                    addr = int(m.group(3), 16)
                    line_map.setdefault((fn_base, ln), []).append(addr)
                elif cur_file:
                    m2 = re.match(r"^(\d+)\s+(0x[0-9a-fA-F]+)", ls)
                    if m2:
                        ln = int(m2.group(1))
                        addr = int(m2.group(2), 16)
                        line_map.setdefault((cur_file, ln), []).append(addr)
    except Exception:
        pass
    return line_map


def export_target_sinks(candidates: list, binary_path: str = "") -> dict:
    """Builds concolic-ready sink RVA manifest (consumed by forge/concolic_engine.py --target-sinks)."""
    abs_bin = os.path.abspath(binary_path) if binary_path and os.path.isfile(binary_path) else ""
    base_vaddr, is_pie = _elf_base_vaddr(abs_bin) if abs_bin else (0, False)
    syms = _load_elf_symbols(abs_bin) if abs_bin else {}
    line_map = _load_dwarf_line_map(abs_bin) if abs_bin else {}

    target_sinks = []
    sink_rvas = []
    seen_rvas = set()

    for cand in candidates:
        if cand.get("is_sanitized"):
            continue
        chain = cand.get("call_chain") or []
        caller_fn = ""
        if len(chain) >= 2:
            caller_fn = str(chain[-2]).split("::")[-1]
        elif chain:
            caller_fn = str(chain[0]).split("::")[-1]
        sink_fn = str(cand.get("sink_function") or "").split("::")[-1]
        sink_file = str(cand.get("sink_file") or "")
        sink_line = int(cand.get("sink_line") or 0)

        resolved_addr = None
        sym_offset = ""
        if abs_bin:
            if sink_file and sink_line > 0:
                d_addrs = line_map.get((os.path.basename(sink_file), sink_line))
                if d_addrs:
                    resolved_addr = d_addrs[0]
                    sym_offset = f"{caller_fn or sink_fn}@L{sink_line}"
            if resolved_addr is None and caller_fn and caller_fn in syms:
                resolved_addr = syms[caller_fn]
                sym_offset = f"{caller_fn}+0x0"
            elif resolved_addr is None and sink_fn and sink_fn in syms:
                resolved_addr = syms[sink_fn]
                sym_offset = f"{sink_fn}+0x0"

        rva = None
        rva_hex = ""
        if resolved_addr is not None:
            rva = (resolved_addr - base_vaddr) if is_pie and resolved_addr >= base_vaddr else resolved_addr
            rva_hex = hex(rva)
            if rva_hex not in seen_rvas:
                seen_rvas.add(rva_hex)
                sink_rvas.append(rva_hex)

        target_sinks.append({
            "candidate_id": cand.get("candidate_id", ""),
            "vuln_class": cand.get("vuln_class", ""),
            "sink_function": cand.get("sink_function", ""),
            "sink_file": sink_file,
            "sink_line": sink_line,
            "sink_call": cand.get("sink_call", ""),
            "source_function": cand.get("source_function", ""),
            "call_chain": chain,
            "exploitability_score": cand.get("exploitability_score", 0),
            "rva": rva,
            "rva_hex": rva_hex,
            "symbol_offset": sym_offset,
        })

    return {
        "status": "success",
        "binary": abs_bin,
        "is_pie": is_pie,
        "base_vaddr": hex(base_vaddr) if abs_bin else "",
        "sink_rvas": sink_rvas,
        "frontier_blocks": list(sink_rvas),
        "target_sinks": target_sinks,
    }


def main():
    parser = argparse.ArgumentParser(description="Interprocedural Taint Propagation Engine")
    parser.add_argument("--call-graph", required=True, help="Path to call_graph.json")
    parser.add_argument("--sink-class", default="", help="Filter by vulnerability class")
    parser.add_argument("--out-json", default="./taint_candidates.json", help="Path to output JSON")
    parser.add_argument("--binary", default="", help="Optional ELF binary path to resolve sink RVAs")
    parser.add_argument("--target-sinks-json", default="", help="Optional path to write concolic-ready sink RVA JSON")

    args = parser.parse_args()

    if not os.path.exists(args.call_graph):
        sys.stderr.write(f"Call graph not found: {args.call_graph}\n")
        sys.exit(1)

    with open(args.call_graph, "r", encoding="utf-8", errors="replace") as f:
        cg_json = json.load(f)

    graph_data = cg_json.get("graph_data", cg_json)
    edge_attr = "links" if "links" in graph_data else "edges"
    try:
        G = nx.node_link_graph(graph_data, edges=edge_attr)
    except TypeError:
        G = nx.node_link_graph(graph_data)

    candidates = trace_interprocedural_paths(G, args.sink_class)

    result = {
        "status": "success",
        "total_candidates": len(candidates),
        "unmitigated_count": len([c for c in candidates if not c["is_sanitized"]]),
        "sanitized_count": len([c for c in candidates if c["is_sanitized"]]),
        "candidates": candidates
    }

    if args.target_sinks_json:
        sinks_doc = export_target_sinks(candidates, binary_path=args.binary)
        ts_path = os.path.abspath(args.target_sinks_json)
        os.makedirs(os.path.dirname(ts_path), exist_ok=True)
        with open(ts_path, "w", encoding="utf-8") as tsf:
            json.dump(sinks_doc, tsf, indent=2)
        result["target_sinks_json"] = ts_path
        result["sink_rvas"] = sinks_doc["sink_rvas"]

    out_json = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

# Comprehensive Sink Taxonomy
SINKS_TAXONOMY = {
    "MEMORY_CORRUPTION": [
        "memcpy", "memmove", "strcpy", "strcat", "sprintf", "vsprintf",
        "gets", "bcopy"
    ],
    "CODE_EXECUTION": [
        "system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execvpe", "execve",
        "os.system", "subprocess.Popen", "subprocess.run", "subprocess.call",
        "Runtime.getRuntime().exec", "ProcessBuilder",
        "eval", "Function", "child_process.exec", "child_process.execSync", "exec.Command",
        "Command::new", "shell_exec", "passthru", "unserialize"
    ],
    "ARBITRARY_READ": [
        "fopen", "open", "readlink", "unlink", "remove", "access",
        "fs.readFile", "fs.readFileSync", "os.ReadFile", "os.Open", "file_get_contents"
    ],
    "SSRF_PIVOT": [
        "curl_easy_setopt", "requests.get", "requests.post", "urllib.request.urlopen",
        "fetch", "axios", "http.Get", "http.Post", "openConnection", "reqwest::get"
    ],
    "FORMAT_STRING": [
        "printf", "fprintf", "sprintf", "vprintf", "vfprintf", "syslog"
    ],
    "DESERIALIZATION": [
        "readObject", "pickle.loads", "yaml.load", "yaml.unsafe_load"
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
    "main", "LLVMFuzzerTestOneInput", "socket_read", "http_read",
    "request.args.get", "request.form.get", "request.get_json", "input",
    "getParameter", "getHeader", "r.FormValue", "r.URL.Query"
]

SANITIZERS_REGEX = re.compile(
    r'\b(sanitize|escape|bounds_check|is_safe)\b',
    re.IGNORECASE
)

def build_sink_lookup():
    lookup = {}
    for vuln_class, funcs in SINKS_TAXONOMY.items():
        for f in funcs:
            lookup[f] = vuln_class
    return lookup


if __name__ == "__main__":
    main()
