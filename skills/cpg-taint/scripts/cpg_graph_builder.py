#!/usr/bin/env python3
"""
cpg_graph_builder.py - Whole-Program AST & Call Graph Generator
Extracts function definitions, call sites, and argument mappings across all
translation units to construct a global directed Call Graph using networkx.
"""

import os
import sys
import re
import json
import argparse
from pathlib import Path
import networkx as nx

# Function definition pattern for C/C++: type name(args) { ... }
FUNC_DEF_PATTERN = re.compile(
    r'(?P<ret_type>(?:(?:extern\s+|static\s+|inline\s+|const\s+|unsigned\s+|signed\s+|struct\s+|enum\s+)*[a-zA-Z_][a-zA-Z0-9_]*\s*(?:\*+\s*|\s+)))\s*'
    r'(?P<func_name>[a-zA-Z_][a-zA-Z0-9_]*)\s*'
    r'\((?P<args>[^)]*)\)\s*'
    r'(?P<attr>(?:__attribute__\s*\(\([^)]*\)\)\s*)*)\s*\{',
    re.MULTILINE
)

# Call site pattern: ident(...)
CALL_PATTERN = re.compile(
    r'\b(?P<callee>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<args>[^;{}]*)\)',
    re.MULTILINE
)

# Keywords to ignore as callees
KEYWORD_BLOCKLIST = {
    "if", "while", "for", "switch", "return", "sizeof", "typeof",
    "case", "catch", "throw", "__attribute__"
}

def strip_c_comments(code: str) -> str:
    """Strips comments while preserving newlines for line number fidelity."""
    def replacer(match):
        s = match.group(0)
        if s.startswith('/'):
            return '\n' * s.count('\n')
        else:
            return s
    pattern = re.compile(
        r'//.*?$|/\*.*?\*/|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"',
        re.DOTALL | re.MULTILINE
    )
    return re.sub(pattern, replacer, code)

def parse_parameters(args_str: str) -> list:
    """Parses parameter string into list of {name, type}."""
    args_str = args_str.strip()
    if not args_str or args_str == "void":
        return []
    params = []
    for part in args_str.split(','):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        if not tokens:
            continue
        last_tok = tokens[-1]
        name = last_tok.replace('*', '').strip()
        type_str = " ".join(tokens[:-1]) if len(tokens) > 1 else tokens[0]
        if '*' in last_tok:
            type_str += ' *'
        params.append({"name": name or f"arg_{len(params)}", "type": type_str.strip()})
    return params

def split_call_args(args_str: str) -> list:
    """Splits call arguments by comma respecting nested parentheses."""
    args = []
    current = []
    depth = 0
    in_quote = False
    quote_char = ''

    for char in args_str:
        if in_quote:
            current.append(char)
            if char == quote_char:
                in_quote = False
            continue

        if char in ['"', "'"]:
            in_quote = True
            quote_char = char
            current.append(char)
        elif char in ['(', '{', '[']:
            depth += 1
            current.append(char)
        elif char in [')', '}', ']']:
            depth -= 1
            current.append(char)
        elif char == ',' and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(char)

    if current:
        remaining = "".join(current).strip()
        if remaining:
            args.append(remaining)

    return args

def extract_functions_from_file(file_path: str) -> list:
    """Parses all function definitions, calls, assignments, and return expressions using SemanticASTParser with regex fallback."""
    try:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        from tree_sitter_engine import SemanticASTParser
        parsed = SemanticASTParser(file_path).parse()
        if "error" not in parsed and parsed.get("functions"):
            out = []
            for fn in parsed["functions"]:
                out.append({
                    "name": fn["name"],
                    "file": fn.get("file", os.path.abspath(file_path)),
                    "start_line": fn.get("start_line", 1),
                    "end_line": fn.get("end_line", 1),
                    "return_type": fn.get("return_type", "auto"),
                    "parameters": fn.get("parameters", []),
                    "calls": fn.get("calls", []),
                    "assignments": fn.get("assignments", []),
                    "returns": fn.get("returns", []),
                })
            return out
    except Exception:
        pass
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            raw_text = f.read()
    except Exception:
        return []

    clean_text = strip_c_comments(raw_text)
    lines = raw_text.splitlines()

    functions = []
    
    # Locate all function definitions by regex and brace balancing
    for m in FUNC_DEF_PATTERN.finditer(clean_text):
        func_name = m.group("func_name")
        if func_name in KEYWORD_BLOCKLIST:
            continue

        start_char = m.start()
        start_line = clean_text[:start_char].count('\n') + 1
        ret_type = m.group("ret_type").strip()
        params = parse_parameters(m.group("args"))

        # Find matching closing brace
        brace_start = m.end() - 1 # Position of '{'
        depth = 1
        i = brace_start + 1
        end_char = len(clean_text)

        while i < len(clean_text) and depth > 0:
            c = clean_text[i]
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
            i += 1

        end_char = i
        end_line = clean_text[:end_char].count('\n') + 1
        body_text = clean_text[brace_start:end_char]

        # Extract calls within function body
        calls = []
        for cm in CALL_PATTERN.finditer(body_text):
            callee = cm.group("callee")
            if callee in KEYWORD_BLOCKLIST:
                continue

            call_char = brace_start + cm.start()
            call_line = clean_text[:call_char].count('\n') + 1
            call_args = split_call_args(cm.group("args"))

            calls.append({
                "callee": callee,
                "line": call_line,
                "args": call_args,
                "raw_call": cm.group(0).strip()
            })

        functions.append({
            "name": func_name,
            "file": os.path.abspath(file_path),
            "start_line": start_line,
            "end_line": end_line,
            "return_type": ret_type,
            "parameters": params,
            "calls": calls
        })

    return functions

_POLYGLOT_FUNC_RE = re.compile(
    r'(?:^\s*def\s+(?P<py_name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<py_args>[^)]*)\)\s*:)|'
    r'(?:^\s*func\s+(?:\([^)]+\)\s*)?(?P<go_name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<go_args>[^)]*)\))|'
    r'(?:^\s*(?:async\s+)?function\s+(?P<js_name>[a-zA-Z_$][a-zA-Z0-9_$]*)\s*\((?P<js_args>[^)]*)\)\s*\{)|'
    r'(?:^\s*(?:public|private|protected)?\s*(?:static\s+)?[a-zA-Z0-9_<>\[\]]+\s+(?P<java_name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<java_args>[^)]*)\)\s*\{)',
    re.MULTILINE
)


def _extract_polyglot_functions(file_path: str) -> list:
    """Lightweight function + callee extractor for Go, Python, Java, and JS/TS files."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            raw_text = f.read()
    except Exception:
        return []
    lines = raw_text.splitlines()
    matches = list(_POLYGLOT_FUNC_RE.finditer(raw_text))
    functions = []
    for idx, m in enumerate(matches):
        fname = m.group("py_name") or m.group("go_name") or m.group("js_name") or m.group("java_name")
        if not fname or fname in KEYWORD_BLOCKLIST:
            continue
        start_char = m.start()
        end_char = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_text)
        start_line = raw_text[:start_char].count("\n") + 1
        end_line = max(start_line, raw_text[:end_char].count("\n"))
        body_text = raw_text[start_char:end_char]
        calls = []
        for cm in CALL_PATTERN.finditer(body_text):
            callee = cm.group("callee")
            if callee in KEYWORD_BLOCKLIST or callee == fname:
                continue
            call_line = start_line + body_text[:cm.start()].count("\n")
            calls.append({
                "callee": callee,
                "line": call_line,
                "args": split_call_args(cm.group("args")),
                "raw_call": cm.group(0).strip(),
            })
        functions.append({
            "name": fname,
            "file": os.path.abspath(file_path),
            "start_line": start_line,
            "end_line": end_line,
            "return_type": "auto",
            "parameters": [],
            "calls": calls,
        })
    return functions


def build_call_graph(project_dir: str, source_files: list = None) -> tuple:
    """Builds a networkx.DiGraph of the whole project."""
    p = Path(project_dir).resolve()
    
    if not source_files:
        source_files = []
        skip_parts = {"node_modules", ".git", "vendor", "dist", "build", "__pycache__", ".artex_cpg"}
        for ext in ["*.c", "*.cpp", "*.cc", "*.cxx", "*.go", "*.py", "*.java", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.php", "*.kt", "*.rs", "*.cs"]:
            for sf in p.rglob(ext):
                if any(part in skip_parts for part in sf.parts):
                    continue
                source_files.append(str(sf))

    G = nx.DiGraph()
    all_functions = {} # node_key -> list of function nodes
    name_counts = {}
    parsed_funcs = []

    for sf in source_files:
        funcs = extract_functions_from_file(sf)
        if not funcs and not sf.endswith((".c", ".cpp", ".cc", ".cxx", ".h", ".hpp")):
            funcs = _extract_polyglot_functions(sf)
        parsed_funcs.extend(funcs)
        for f in funcs:
            name_counts[f["name"]] = name_counts.get(f["name"], 0) + 1

    # 1. First pass: extract all function definitions with relative-path qualified keys when symbols collide
    def _rel_file_key(fpath: str) -> str:
        try:
            rel = os.path.relpath(fpath, str(p)).replace("\\", "/")
            if not rel.startswith(".."):
                return rel
        except Exception:
            pass
        return Path(fpath).name

    for f in parsed_funcs:
        fname = f["name"]
        rel_f = _rel_file_key(f["file"])
        node_key = fname if name_counts.get(fname, 0) <= 1 else f"{rel_f}::{fname}"
        all_functions.setdefault(node_key, []).append(f)

        is_entrypoint = (fname == "main" or fname.startswith("LLVMFuzzerTestOneInput") or fname.startswith("fuzzerTestOneInput"))
        G.add_node(
            node_key,
            symbol_name=fname,
            file=f["file"],
            rel_file=rel_f,
            start_line=f["start_line"],
            end_line=f["end_line"],
            return_type=f["return_type"],
            parameters=f["parameters"],
            assignments=f.get("assignments", []),
            returns=f.get("returns", []),
            is_entrypoint=is_entrypoint,
        )

    # 2. Second pass: resolve edges (caller -> callee), handling obj.method / this->method / Ns::method
    for caller_key, f_list in all_functions.items():
        for f in f_list:
            caller_rel = _rel_file_key(f["file"])
            for call in f["calls"]:
                callee_name = call["callee"]
                short_callee = callee_name.split("->")[-1].split(".")[-1].split("::")[-1]
                same_file_exact = f"{caller_rel}::{callee_name}"
                same_file_short = f"{caller_rel}::{short_callee}"
                if G.has_node(same_file_exact):
                    callee_key = same_file_exact
                elif G.has_node(same_file_short):
                    callee_key = same_file_short
                elif G.has_node(callee_name):
                    callee_key = callee_name
                elif G.has_node(short_callee):
                    callee_key = short_callee
                else:
                    matched = [
                        k for k in G.nodes()
                        if k.endswith("::" + callee_name) or (short_callee and k.endswith("::" + short_callee))
                    ]
                    callee_key = matched[0] if matched else callee_name
                    if not G.has_node(callee_key):
                        G.add_node(
                            callee_key,
                            symbol_name=short_callee or callee_name,
                            file="external",
                            start_line=0,
                            end_line=0,
                            return_type="unknown",
                            parameters=[],
                            is_entrypoint=False,
                            is_external=True
                        )

                G.add_edge(
                    caller_key,
                    callee_key,
                    file=f["file"],
                    line=call["line"],
                    args=call["args"],
                    raw_call=call["raw_call"]
                )

    return G, all_functions

def main():
    parser = argparse.ArgumentParser(description="Whole-Program AST & Call Graph Generator")
    parser.add_argument("--project-dir", required=True, help="Project directory to analyze")
    parser.add_argument("--compile-commands", help="Path to compile_commands.json")
    parser.add_argument("--out-json", default="./call_graph.json", help="Output path for Call Graph JSON")
    
    args = parser.parse_args()
    project_dir = os.path.abspath(args.project_dir)

    sources = []
    if args.compile_commands and os.path.exists(args.compile_commands):
        try:
            with open(args.compile_commands, "r", encoding="utf-8", errors="replace") as f:
                comp_db = json.load(f)
                for item in comp_db:
                    raw_file = item.get("file", "")
                    if not raw_file:
                        continue
                    item_dir = item.get("directory") or project_dir
                    resolved = raw_file if os.path.isabs(raw_file) else os.path.normpath(os.path.join(item_dir, raw_file))
                    if "CMakeFiles" in Path(resolved).parts or Path(resolved).name.startswith(("CompilerId", "CMakeCCompilerId", "CMakeCXXCompilerId")):
                        continue
                    if os.path.isfile(resolved):
                        sources.append(resolved)
        except Exception:
            sources = []

    G, all_functions = build_call_graph(project_dir, sources)

    # Calculate graph summary
    entrypoints = [n for n, d in G.nodes(data=True) if d.get("is_entrypoint")]
    externals = [n for n, d in G.nodes(data=True) if d.get("is_external")]
    defined_funcs = [n for n, d in G.nodes(data=True) if not d.get("is_external")]

    try:
        graph_data = nx.node_link_data(G, edges="links")
    except TypeError:
        graph_data = nx.node_link_data(G)
    summary = {
        "project_dir": project_dir,
        "total_nodes": G.number_of_nodes(),
        "total_edges": G.number_of_edges(),
        "defined_functions_count": len(defined_funcs),
        "external_functions_count": len(externals),
        "entrypoints": entrypoints,
        "graph_data": graph_data
    }

    out_json = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    result = {
        "status": "success",
        "out_file": out_json,
        "total_functions": G.number_of_nodes(),
        "total_call_edges": G.number_of_edges(),
        "entrypoints": entrypoints
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
