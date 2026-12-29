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
    return origin_vars or {"*"}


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

                # Trace detailed hop information + parameter-index / return-value taint bindings
                call_trace = []
                is_sanitized = False
                caller_tainted_params = _extract_source_origin_vars(G, src, source_set)
                taint_broken = False

                for i in range(len(path) - 1):
                    caller = path[i]
                    callee = path[i + 1]
                    edge_data = G.get_edge_data(caller, callee, default={})
                    caller_node = G.nodes[caller] if caller in G.nodes else {}

                    # Forward intra-procedural def-use & return-value taint propagation inside caller
                    if "*" not in caller_tainted_params:
                        expanded_taint = set(caller_tainted_params)
                        for assign in caller_node.get("assignments", []):
                            expr_s = str(assign.get("expr", ""))
                            if any(re.search(r"\b" + re.escape(tv) + r"\b", expr_s) for tv in expanded_taint):
                                if assign.get("target"):
                                    expanded_taint.add(assign["target"])
                        short_callee = callee.split("::")[-1]
                        for c_item in caller_node.get("assignments", []):
                            cex = str(c_item.get("expr", ""))
                            if (f"{callee}(" in cex or f"{short_callee}(" in cex) and c_item.get("target"):
                                expanded_taint.add(c_item["target"])
                        caller_tainted_params = expanded_taint

                    hop_file = edge_data.get("file", "")
                    hop_line = edge_data.get("line", 0)
                    hop_args = edge_data.get("args", [])
                    raw_call = edge_data.get("raw_call", "")

                    # Only mark sanitized if a sanitizer acts on a tainted variable (not unrelated helper args)
                    if raw_call and SANITIZERS_REGEX.search(raw_call):
                        if "*" in caller_tainted_params or any(
                            re.search(r"\b" + re.escape(tv) + r"\b", raw_call)
                            for tv in caller_tainted_params
                        ):
                            is_sanitized = True

                    # Reject constant-only calls (e.g. helper("const_literal")) from carrying taint forward
                    if hop_args and all(_is_constant_arg_expr(a) for a in hop_args):
                        taint_broken = True
                        break

                    # Map tainted arguments at caller into callee's formal parameter names by index
                    callee_params = G.nodes[callee].get("parameters", []) if callee in G.nodes else []
                    bound_params = []
                    any_tainted_arg = False
                    for arg_idx, arg_expr in enumerate(hop_args):
                        if _is_constant_arg_expr(arg_expr):
                            continue
                        tainted_hit = ("*" in caller_tainted_params) or any(
                            re.search(r"\b" + re.escape(tv) + r"\b", str(arg_expr))
                            for tv in caller_tainted_params
                        )
                        if tainted_hit:
                            any_tainted_arg = True
                            if arg_idx < len(callee_params):
                                cname = callee_params[arg_idx].get("name", "")
                                if cname:
                                    bound_params.append(cname)
                    if hop_args and not any_tainted_arg and "*" not in caller_tainted_params:
                        taint_broken = True
                        break
                    if bound_params:
                        caller_tainted_params = set(bound_params)

                    call_trace.append({
                        "caller": caller,
                        "callee": callee,
                        "file": hop_file,
                        "line": hop_line,
                        "args": hop_args,
                        "bound_params": bound_params,
                        "raw_call": raw_call
                    })

                if taint_broken or not call_trace:
                    continue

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

# Cleanly removed legacy duplicate block
