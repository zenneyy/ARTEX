#!/usr/bin/env python3
"""
cpg_analyzer.py - Code Property Graph & Semantic Taint Analysis Engine
Performs source-to-sink reachability analysis and extracts minimal code slices.
"""

import sys
import os
import re
import json
import argparse

# Comprehensive taxonomy of Sources, Sinks, and Sanitizers by language
TAINT_CONFIG = {
    "c": {
        "sources": [
            r"\b(recv|read|fgets|gets|recvfrom|readlink|getenv)\b",
            r"\bargv\[\d+\]",
        ],
        "sinks": {
            "CODE_EXECUTION": [r"\b(system|popen|execl|execlp|execle|execv|execvp|execvpe)\s*\("],
            "MEMORY_CORRUPTION": [r"\b(strcpy|strcat|sprintf|vsprintf|memcpy|memmove)\s*\("],
            "ARBITRARY_READ": [r"\b(fopen|open)\s*\("]
        },
        "sanitizers": [r"\b(sanitize|escape|bounds_check|is_safe)\b"]
    },
    "python": {
        "sources": [
            r"\b(request\.(args|form|values|json|data|headers)|sys\.argv|input|os\.environ)\b",
            r"\b(socket\.recv|recvfrom)\b"
        ],
        "sinks": {
            "CODE_EXECUTION": [
                r"\b(os\.system|subprocess\.(Popen|run|call|check_output)|eval|exec)\s*\(",
                r"\b(pickle\.loads|yaml\.load|yaml\.unsafe_load)\s*\("
            ],
            "ARBITRARY_READ": [r"\b(open|pathlib\.Path)\s*\("],
            "SSRF_PIVOT": [r"\b(requests\.(get|post|put|delete)|urllib\.request\.urlopen)\s*\("]
        },
        "sanitizers": [r"\b(shlex\.quote|escape|is_safe|UUID)\b"]
    },
    "javascript": {
        "sources": [
            r"\b(req\.(body|query|params|headers)|process\.argv)\b",
            r"\b(location\.(search|hash)|document\.cookie)\b"
        ],
        "sinks": {
            "CODE_EXECUTION": [
                r"\b(child_process\.(exec|execSync|spawn|spawnSync)|eval|vm\.runInContext)\s*\(",
                r"\bFunction\s*\("
            ],
            "ARBITRARY_READ": [r"\b(fs\.(readFile|readFileSync|createReadStream))\s*\("],
            "SSRF_PIVOT": [r"\b(axios|fetch|http\.get|https\.get)\s*\("]
        },
        "sanitizers": [r"\b(validator|escape|encodeURIComponent|DOMPurify)\b"]
    },
    "go": {
        "sources": [
            r"\b(r\.URL\.Query|r\.Body|r\.FormValue|r\.Header|os\.Args)\b",
            r"\b(net\.Conn\.Read)\b"
        ],
        "sinks": {
            "CODE_EXECUTION": [r"\b(exec\.Command|exec\.CommandContext)\s*\("],
            "ARBITRARY_READ": [r"\b(os\.Open|os\.ReadFile|ioutil\.ReadFile)\s*\("],
            "SSRF_PIVOT": [r"\b(http\.Get|http\.Post|client\.Do)\s*\("]
        },
        "sanitizers": [r"\b(filepath\.Clean|url\.QueryEscape|strconv\.Atoi)\b"]
    },
    "rust": {
        "sources": [r"\b(env::args|stdin\(\)\.read|web::Query|web::Json)\b"],
        "sinks": {
            "CODE_EXECUTION": [r"\b(Command::new)\s*\("],
            "ARBITRARY_READ": [r"\b(fs::read|fs::read_to_string|File::open)\s*\("],
            "SSRF_PIVOT": [r"\b(reqwest::get|Client::new)\s*\("]
        },
        "sanitizers": [r"\b(canonicalize|parse::<usize>|parse::<i64>)\b"]
    },
    "java": {
        "sources": [r"\b(getParameter|getHeader|getQueryString|@RequestParam|@RequestBody|@PathVariable)\b"],
        "sinks": {
            "CODE_EXECUTION": [r"\b(Runtime\.getRuntime\(\)\.exec|ProcessBuilder|parseExpression|readObject)\s*\("],
            "SQL_INJECTION": [r"\b(executeQuery|executeUpdate|createQuery)\s*\("],
            "SSRF_PIVOT": [r"\b(new\s+URL|openConnection)\s*\("]
        },
        "sanitizers": [r"\b(setString|setInt|Encode\.forHtml|FilenameUtils\.getName)\b"]
    },
    "php": {
        "sources": [r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b"],
        "sinks": {
            "CODE_EXECUTION": [r"\b(system|exec|shell_exec|passthru|eval|unserialize)\s*\("],
            "ARBITRARY_READ": [r"\b(file_get_contents|fopen|include|require)\s*\("]
        },
        "sanitizers": [r"\b(escapeshellarg|escapeshellcmd|intval|htmlspecialchars|basename)\b"]
    }
}
TAINT_CONFIG["cpp"] = TAINT_CONFIG["c"]
TAINT_CONFIG["typescript"] = TAINT_CONFIG["javascript"]

class TaintPath:
    def __init__(self, file_path, source_line, source_text, sink_line, sink_text, sink_class, var_name, sanitized=False):
        self.file_path = file_path
        self.source_line = source_line
        self.source_text = source_text.strip()
        self.sink_line = sink_line
        self.sink_text = sink_text.strip()
        self.sink_class = sink_class
        self.var_name = var_name
        self.sanitized = sanitized

    def to_dict(self):
        return {
            "file": self.file_path,
            "source_line": self.source_line,
            "source": self.source_text,
            "sink_line": self.sink_line,
            "sink": self.sink_text,
            "sink_class": self.sink_class,
            "tainted_var": self.var_name,
            "is_sanitized": self.sanitized
        }

def _strip_comments_and_strings_for_braces(line: str, in_block_comment: bool) -> tuple[str, bool, bool]:
    """Returns (brace_only_code, is_pure_comment, next_in_block_comment)."""
    out = []
    i = 0
    n = len(line)
    in_q = ""
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_q:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_q:
                in_q = ""
            i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "/":
            break
        if ch in ('"', "'", "`"):
            in_q = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    code = "".join(out)
    return code, (not code.strip()), in_block_comment


def analyze_file(file_path, lang):
    cfg = TAINT_CONFIG.get(lang)
    if not cfg:
        return []

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except Exception:
        return []

    paths = []
    active_taints = {}  # var_name -> (line_num, line_text, is_sanitized_in_scope, san_depth)
    scope_depth = 0
    scope_vars: list[set] = [set()]

    source_regexes = [re.compile(s) for s in cfg["sources"]]
    sanitizer_regexes = [re.compile(s) for s in cfg["sanitizers"]]
    assign_stmt_re = re.compile(
        r"^\s*(?:(?:const|let|var|auto|val|mut|final|static|unsigned|signed|struct)\s+)*"
        r"(?:(?:[A-Za-z_][A-Za-z0-9_<>\[\]:.]*(?:\s*\*+\s*|\s+))+)"
        r"?([a-zA-Z_$][a-zA-Z0-9_$.]*)\s*(?::=|=)(?!=)\s*(.+)"
    )

    def _clear_scope_vars(level_set: set):
        for v in level_set:
            active_taints.pop(v, None)
        # Sanitization inside a nested conditional branch must not suppress unguarded post-branch sinks:
        # revert branch-local sanitized flags unless guaranteed dominating.
        for tv, (sline, stext, san_flag, san_depth) in list(active_taints.items()):
            if san_flag and san_depth >= scope_depth:
                active_taints[tv] = (sline, stext, False, san_depth)

    indent_stack: list[int] = [0]
    in_block_comment = False
    for line_idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped:
            continue
        if lang == "python":
            if stripped.startswith("#"):
                continue
            code_part = line
            cur_indent = len(line) - len(line.lstrip(" \t"))
            while len(indent_stack) > 1 and cur_indent < indent_stack[-1]:
                indent_stack.pop()
                level_vars = scope_vars.pop() if len(scope_vars) > 1 else set()
                scope_depth = max(0, len(indent_stack) - 1)
                _clear_scope_vars(level_vars)
            if cur_indent > indent_stack[-1]:
                indent_stack.append(cur_indent)
                scope_depth = len(indent_stack) - 1
                scope_vars.append(set())
            opens = closes = 0
            leading_closes = trailing_opens = 0
        else:
            if stripped.startswith("#"):
                continue
            code_part, pure_comment, in_block_comment = _strip_comments_and_strings_for_braces(line, in_block_comment)
            if pure_comment:
                continue
            # Handle '} else {' cleanly: process closing braces BEFORE opening braces on the same line
            # so if-branch sanitization/locals cannot bleed into else-branch.
            brace_seq = [ch for ch in code_part if ch in ("{", "}")]
            leading_closes = 0
            while leading_closes < len(brace_seq) and brace_seq[leading_closes] == "}":
                leading_closes += 1
            for _ in range(leading_closes):
                if len(scope_vars) > 1:
                    _clear_scope_vars(scope_vars.pop())
                    scope_depth = max(0, scope_depth - 1)
            rem_seq = brace_seq[leading_closes:]
            rem_opens = rem_seq.count("{")
            rem_closes = rem_seq.count("}")
            if rem_opens > rem_closes:
                for _ in range(rem_opens - rem_closes):
                    scope_depth += 1
                    scope_vars.append(set())
            trailing_closes = max(0, rem_closes - rem_opens)
            opens = rem_opens
            closes = rem_closes

        # Check block-level overwrite / field-alias / sanitization tracking
        am = assign_stmt_re.match(code_part)
        lhs_var = am.group(1).strip() if am else ""
        rhs_expr = am.group(2).strip() if am else ""

        src_hit = any(s_re.search(code_part) for s_re in source_regexes)
        line_sanitized = any(san_re.search(code_part) for san_re in sanitizer_regexes)

        if src_hit:
            tname = lhs_var or "<direct_input>"
            if tname == "<direct_input>" and lang == "c":
                buf_m = re.search(r"\b(?:read|recv|recvfrom|readlink)\s*\(\s*[^,]+,\s*([A-Za-z_][A-Za-z0-9_]*)", code_part)
                if not buf_m:
                    buf_m = re.search(r"\b(?:fgets|gets)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)", code_part)
                if buf_m:
                    tname = buf_m.group(1)
            if tname != "<direct_input>":
                is_new_var = tname not in active_taints
                active_taints[tname] = (line_idx, line, line_sanitized, scope_depth)
                if is_new_var:
                    scope_vars[-1].add(tname)
        elif lhs_var:
            propagated_from = None
            for tv, tmeta in active_taints.items():
                if tv == "<direct_input>" or tv == lhs_var:
                    continue
                if re.search(r"\b" + re.escape(tv) + r"(?:\.[A-Za-z0-9_]+)?\b", rhs_expr):
                    propagated_from = (tv, tmeta)
                    break
            if propagated_from is not None:
                _, (sline, stext, prior_san, prior_depth) = propagated_from
                is_san = prior_san or line_sanitized
                is_new_var = lhs_var not in active_taints
                active_taints[lhs_var] = (sline, stext, is_san, scope_depth if line_sanitized else prior_depth)
                if is_new_var:
                    scope_vars[-1].add(lhs_var)
            elif lhs_var in active_taints and line_sanitized and re.search(r"\b" + re.escape(lhs_var) + r"\b", rhs_expr):
                sline, stext, _, _ = active_taints[lhs_var]
                active_taints[lhs_var] = (sline, stext, True, scope_depth)
            else:
                active_taints.pop(lhs_var, None)

        # Upstream path-sensitive sanitizer call without assignment marks matching var at current scope depth
        if not src_hit and line_sanitized:
            for tv, (sline, stext, _, _) in list(active_taints.items()):
                if tv != "<direct_input>" and re.search(r"\b" + re.escape(tv) + r"\b", code_part):
                    active_taints[tv] = (sline, stext, True, scope_depth)

        # Check for Sinks
        for sink_class, sink_patterns in cfg["sinks"].items():
            for sink_pat in sink_patterns:
                if re.search(sink_pat, code_part):
                    if src_hit and not lhs_var and not line_sanitized:
                        paths.append(TaintPath(
                            file_path=os.path.abspath(file_path),
                            source_line=line_idx,
                            source_text=line,
                            sink_line=line_idx,
                            sink_text=line,
                            sink_class=sink_class,
                            var_name="<direct_input>",
                            sanitized=False
                        ))
                    for var, (src_line, src_text, is_san, _) in active_taints.items():
                        if var != "<direct_input>" and re.search(r"\b" + re.escape(var) + r"(?:\.[A-Za-z0-9_]+)?\b", code_part):
                            sanitized = is_san or line_sanitized
                            paths.append(TaintPath(
                                file_path=os.path.abspath(file_path),
                                source_line=src_line,
                                source_text=src_text,
                                sink_line=line_idx,
                                sink_text=line,
                                sink_class=sink_class,
                                var_name=var,
                                sanitized=sanitized
                            ))

        if lang != "python" and trailing_closes > 0:
            for _ in range(trailing_closes):
                if len(scope_vars) > 1:
                    _clear_scope_vars(scope_vars.pop())
                    scope_depth = max(0, scope_depth - 1)

    return paths

def detect_language(ext):
    ext = ext.lower()
    if ext in [".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"]:
        return "c"
    elif ext in [".py"]:
        return "python"
    elif ext in [".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"]:
        return "javascript"
    elif ext in [".go"]:
        return "go"
    elif ext in [".rs"]:
        return "rust"
    elif ext in [".java", ".kt", ".kts"]:
        return "java"
    elif ext in [".php"]:
        return "php"
    return None

def scan_directory(target_dir):
    results = []
    for root, dirnames, files in os.walk(target_dir):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "vendor", "dist", "target", "__pycache__") and not d.startswith(".artex_")]
        for f in files:
            ext = os.path.splitext(f)[1]
            lang = detect_language(ext)
            if lang:
                file_path = os.path.join(root, f)
                file_paths = analyze_file(file_path, lang)
                for p in file_paths:
                    results.append(p.to_dict())
    return results

def _cpg_ast_scan(target_path: str, is_dir: bool = False) -> tuple[list[dict], str]:
    """Run Tree-sitter SemanticASTParser + CPG Graph + Interprocedural Taint first, returning normalized paths and backend status."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    try:
        import cpg_graph_builder
        import interprocedural_taint
    except Exception as exc:
        return [], f"defuse_only (cpg import unavailable: {exc})"
    try:
        scan_dir = target_path if is_dir else os.path.dirname(os.path.abspath(target_path))
        source_files = None if is_dir else [os.path.abspath(target_path)]
        G, _all_functions = cpg_graph_builder.build_call_graph(scan_dir, source_files=source_files)
        raw_paths = interprocedural_taint.trace_interprocedural_paths(G)
    except Exception as exc:
        return [], f"defuse_fallback (cpg runtime error: {exc})"
    target_abs = os.path.abspath(target_path)
    out = []
    for rp in raw_paths:
        sfile = os.path.abspath(str(rp.get("sink_file") or rp.get("source_file") or target_abs))
        if not is_dir and sfile != target_abs:
            continue
        src_fn = rp.get("source_function") or rp.get("source_func") or "source"
        sink_fn = rp.get("sink_function") or rp.get("sink_func") or "sink"
        call_chain = rp.get("call_chain") or []
        out.append({
            "file": sfile,
            "source_line": rp.get("source_line", 0),
            "source": f"{src_fn}() [AST/CPG]",
            "sink_line": rp.get("sink_line", 0),
            "sink": rp.get("sink_call") or rp.get("raw_call") or sink_fn,
            "sink_class": rp.get("vuln_class", "CODE_EXECUTION"),
            "tainted_var": " -> ".join(call_chain) if call_chain else rp.get("param", "<interprocedural>"),
            "is_sanitized": bool(rp.get("is_sanitized", False)),
            "analysis_backend": "tree_sitter_cpg",
        })
    return out, "tree_sitter_cpg+defuse"


def main():
    parser = argparse.ArgumentParser(description="Code Property Graph & Semantic Taint Analyzer")
    parser.add_argument("--dir", required=False, default="", help="Target codebase directory to scan")
    parser.add_argument("--file", help="Single source file to analyze")

    args = parser.parse_args()

    if args.file and os.path.isfile(args.file):
        ext = os.path.splitext(args.file)[1]
        lang = detect_language(ext)
        if not lang:
            print(json.dumps({"error": f"Unsupported language for file: {args.file}"}))
            sys.exit(1)
        cpg_paths, engine_label = _cpg_ast_scan(args.file, is_dir=False)
        local_paths = [p.to_dict() for p in analyze_file(args.file, lang)]
    elif args.dir:
        cpg_paths, engine_label = _cpg_ast_scan(args.dir, is_dir=True)
        local_paths = scan_directory(args.dir)
    else:
        print(json.dumps({"error": "Either --dir or --file must be provided"}))
        sys.exit(1)

    seen_keys = {(p["file"], p["sink_line"], p["sink_class"], p["source_line"], p["tainted_var"]) for p in local_paths}
    taint_paths = list(local_paths)
    for cp in cpg_paths:
        ckey = (cp["file"], cp["sink_line"], cp["sink_class"], cp["source_line"], cp["tainted_var"])
        if ckey not in seen_keys:
            seen_keys.add(ckey)
            taint_paths.append(cp)

    output = {
        "status": "success",
        "analysis_engine": engine_label,
        "cpg_interprocedural_paths": len(cpg_paths),
        "total_paths": len(taint_paths),
        "unmitigated_paths": [p for p in taint_paths if not p["is_sanitized"]],
        "sanitized_paths": [p for p in taint_paths if p["is_sanitized"]]
    }
    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    main()
