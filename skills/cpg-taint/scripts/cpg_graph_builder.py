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
import shlex
import argparse
from pathlib import Path
import networkx as nx

_SAFE_MACRO_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:=[^\x00;|&$`\n\r<>]*)?$")
_UNTRUSTED_FLAG_PREFIXES = (
    "-Xclang", "-plugin", "-fplugin", "-load", "-mllvm", "-wrapper", "-specs", "--specs"
)
_SHELL_META_RE = re.compile(r"[;|&$`<>`\r\n]")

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
    for part in split_call_args(args_str):
        part = part.strip()
        if not part or part == "...":
            continue
        # Strip C++ default value if present
        eq_part = part.split("=", 1)[0].strip()
        # Handle function pointer params like `int (*cb)(int, char*)`
        fp_m = re.search(r"\(\s*\*+\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", eq_part)
        if fp_m:
            params.append({"name": fp_m.group(1), "type": eq_part})
            continue
        tokens = eq_part.split()
        if not tokens:
            continue
        last_tok = tokens[-1]
        name = re.sub(r"[\*\[\]&]+", "", last_tok).strip()
        type_str = " ".join(tokens[:-1]) if len(tokens) > 1 else tokens[0]
        if "*" in last_tok:
            type_str += " *"
        if "&" in last_tok:
            type_str += " &"
        params.append({"name": name or f"arg_{len(params)}", "type": type_str.strip()})
    return params


def _is_safe_flag_value(val: str) -> bool:
    if not val or "\x00" in val or _SHELL_META_RE.search(val):
        return False
    low = val.strip().lower()
    if any(low.startswith(p.lower()) for p in _UNTRUSTED_FLAG_PREFIXES):
        return False
    return True


def _normalize_include_dir(raw_dir: str, base_dir: str, project_dir: str) -> str:
    if not _is_safe_flag_value(raw_dir):
        return ""
    cleaned = raw_dir.strip().strip('"').strip("'")
    if not cleaned:
        return ""
    cand = cleaned if os.path.isabs(cleaned) else os.path.normpath(os.path.join(base_dir or project_dir, cleaned))
    return os.path.abspath(cand)


def parse_compile_commands(comp_db_path: str, project_dir: str) -> dict:
    """Safely extracts source files and sanitized -I/-D flags from compile_commands.json."""
    sources = []
    seen_sources = set()
    global_includes = []
    seen_includes = set()
    global_defs = []
    seen_defs = set()
    per_file = {}

    if not comp_db_path or not os.path.isfile(comp_db_path):
        return {"sources": [], "include_dirs": [], "definitions": [], "per_file": {}}

    try:
        with open(comp_db_path, "r", encoding="utf-8", errors="replace") as f:
            comp_db = json.load(f)
    except Exception:
        return {"sources": [], "include_dirs": [], "definitions": [], "per_file": {}}

    if not isinstance(comp_db, list):
        return {"sources": [], "include_dirs": [], "definitions": [], "per_file": {}}

    for item in comp_db:
        if not isinstance(item, dict):
            continue
        raw_file = item.get("file", "")
        if not raw_file:
            continue
        item_dir = item.get("directory") or project_dir
        resolved = raw_file if os.path.isabs(raw_file) else os.path.normpath(os.path.join(item_dir, raw_file))
        resolved = os.path.abspath(resolved)
        if "CMakeFiles" in Path(resolved).parts or Path(resolved).name.startswith(("CompilerId", "CMakeCCompilerId", "CMakeCXXCompilerId")):
            continue

        tokens = []
        if isinstance(item.get("arguments"), list):
            tokens = [str(t) for t in item["arguments"]]
        elif isinstance(item.get("command"), str) and item["command"].strip():
            try:
                tokens = shlex.split(item["command"], posix=(os.name != "nt"))
            except Exception:
                tokens = item["command"].split()

        file_incs = []
        file_defs = []
        i = 0
        while i < len(tokens):
            tok = str(tokens[i]).strip()
            if not tok or tok.startswith("@"):
                i += 1
                continue
            low_tok = tok.lower()
            if any(low_tok.startswith(p.lower()) for p in _UNTRUSTED_FLAG_PREFIXES):
                # Skip untrusted flag and any immediate argument token
                if tok in ("-Xclang", "-plugin", "-fplugin", "-load", "-mllvm", "-wrapper") and i + 1 < len(tokens):
                    i += 2
                else:
                    i += 1
                continue
            if _SHELL_META_RE.search(tok):
                i += 1
                continue

            inc_raw = ""
            def_raw = ""
            if tok in ("-I", "-isystem", "/I"):
                if i + 1 < len(tokens):
                    inc_raw = str(tokens[i + 1])
                    i += 2
                else:
                    i += 1
                    continue
            elif tok.startswith("-I") and len(tok) > 2:
                inc_raw = tok[2:]
                i += 1
            elif tok.startswith("/I") and len(tok) > 2:
                inc_raw = tok[2:]
                i += 1
            elif tok.startswith("-isystem="):
                inc_raw = tok[len("-isystem="):]
                i += 1
            elif tok.startswith("-isystem") and len(tok) > len("-isystem"):
                inc_raw = tok[len("-isystem"):]
                i += 1
            elif tok in ("-D", "/D"):
                if i + 1 < len(tokens):
                    def_raw = str(tokens[i + 1])
                    i += 2
                else:
                    i += 1
                    continue
            elif (tok.startswith("-D") or tok.startswith("/D")) and len(tok) > 2:
                def_raw = tok[2:]
                i += 1
            else:
                i += 1
                continue

            if inc_raw:
                norm_inc = _normalize_include_dir(inc_raw, item_dir, project_dir)
                if norm_inc:
                    if norm_inc not in file_incs:
                        file_incs.append(norm_inc)
                    if norm_inc not in seen_includes:
                        seen_includes.add(norm_inc)
                        global_includes.append(norm_inc)
            if def_raw:
                clean_def = def_raw.strip()
                if _SAFE_MACRO_RE.match(clean_def):
                    if clean_def not in file_defs:
                        file_defs.append(clean_def)
                    if clean_def not in seen_defs:
                        seen_defs.add(clean_def)
                        global_defs.append(clean_def)

        if os.path.isfile(resolved):
            if resolved not in seen_sources:
                seen_sources.add(resolved)
                sources.append(resolved)
            per_file[resolved] = {
                "include_dirs": file_incs,
                "definitions": file_defs,
            }

    return {
        "sources": sources,
        "include_dirs": global_includes,
        "definitions": global_defs,
        "per_file": per_file,
    }


def _parse_definitions_map(definitions: list | None) -> dict:
    macros = {}
    for d in (definitions or []):
        s = str(d).strip()
        if s.startswith("-D"):
            s = s[2:]
        if not s or not _SAFE_MACRO_RE.match(s):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            macros[k.strip()] = v.strip()
        else:
            macros[s] = "1"
    return macros


def _eval_pp_condition(cond: str, macros: dict) -> bool | None:
    c = cond.strip()
    m_def = re.fullmatch(r"!\s*defined\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", c)
    if m_def:
        return m_def.group(1) not in macros
    m_def2 = re.fullmatch(r"defined\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", c)
    if m_def2:
        return m_def2.group(1) in macros
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", c):
        if c not in macros:
            return None
        val = macros[c].strip()
        return val not in ("0", "false", "FALSE", "")
    m_eq = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*(==|!=)\s*(-?\d+)", c)
    if m_eq:
        name, op, rhs = m_eq.groups()
        if name not in macros:
            return None
        try:
            lhs = int(macros[name], 0)
            rhs_i = int(rhs, 0)
            return (lhs == rhs_i) if op == "==" else (lhs != rhs_i)
        except ValueError:
            return None
    return None


def _apply_c_preprocessor_defs(code: str, definitions: list | None) -> tuple[str, bool]:
    """Applies -D conditional compilation & safe identifier macro expansion while preserving line numbers."""
    macros = _parse_definitions_map(definitions)
    if not macros:
        return code, False

    lines = code.splitlines(keepends=True)
    out_lines = []
    # Stack entries: (known_bool_or_None, active_now, any_branch_taken)
    stack = []
    changed = False

    def _parent_active() -> bool:
        return all(item[1] for item in stack)

    for ln in lines:
        st = ln.strip()
        nl = "\n" if ln.endswith("\n") else ""
        if st.startswith("#"):
            m_ifdef = re.match(r"^#\s*(ifdef|ifndef)\s+([A-Za-z_][A-Za-z0-9_]*)\b", st)
            m_if = re.match(r"^#\s*if\s+(.+)$", st)
            m_elif = re.match(r"^#\s*elif\s+(.+)$", st)
            m_else = re.match(r"^#\s*else\b", st)
            m_endif = re.match(r"^#\s*endif\b", st)

            if m_ifdef:
                kw, sym = m_ifdef.groups()
                if sym in macros:
                    is_def = macros[sym].strip() not in ("0",) if kw == "ifdef" else False
                    if kw == "ifdef":
                        cond_res = True
                    else:
                        cond_res = False
                    act = _parent_active() and cond_res
                    stack.append([True, act, act])
                    changed = True
                else:
                    # Ifndef for an undefined macro is active when -D was supplied
                    if kw == "ifndef":
                        act = _parent_active()
                        stack.append([True, act, act])
                    else:
                        stack.append([None, _parent_active(), True])
                out_lines.append(ln)
                continue
            elif m_if:
                ev = _eval_pp_condition(m_if.group(1), macros)
                if ev is not None:
                    act = _parent_active() and ev
                    stack.append([True, act, act])
                    changed = True
                else:
                    stack.append([None, _parent_active(), True])
                out_lines.append(ln)
                continue
            elif m_elif and stack:
                known, _, taken = stack[-1]
                if known:
                    ev = _eval_pp_condition(m_elif.group(1), macros)
                    if ev is not None and not taken:
                        act = _parent_active() and ev
                        stack[-1][1] = act
                        stack[-1][2] = act
                    else:
                        stack[-1][1] = False
                out_lines.append(ln)
                continue
            elif m_else and stack:
                known, _, taken = stack[-1]
                if known:
                    parent_ok = all(item[1] for item in stack[:-1])
                    stack[-1][1] = parent_ok and (not taken)
                    stack[-1][2] = True
                out_lines.append(ln)
                continue
            elif m_endif and stack:
                stack.pop()
                out_lines.append(ln)
                continue

        if stack and not _parent_active():
            out_lines.append(nl)
            changed = True
            continue

        cur_ln = ln
        for mname, mval in macros.items():
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", mval) and re.search(r"\b" + re.escape(mname) + r"\b", cur_ln):
                if not st.startswith("#"):
                    new_ln = re.sub(r"\b" + re.escape(mname) + r"\b", mval, cur_ln)
                    if new_ln != cur_ln:
                        cur_ln = new_ln
                        changed = True
        out_lines.append(cur_ln)

    return "".join(out_lines), changed


def _resolve_included_headers(file_path: str, include_dirs: list | None, project_dir: str = "") -> list:
    """Resolves local #include headers using -I include_dirs without leaving project/include bounds."""
    resolved_headers = []
    seen = set()
    search_roots = []
    if file_path:
        search_roots.append(os.path.dirname(os.path.abspath(file_path)))
    for inc in (include_dirs or []):
        if inc and os.path.isdir(inc):
            search_roots.append(os.path.abspath(inc))
    if project_dir and os.path.isdir(project_dir):
        search_roots.append(os.path.abspath(project_dir))

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read(65536)
    except Exception:
        return []

    inc_re = re.compile(r'^\s*#\s*include\s+[<"]([^">]+)[">]', re.MULTILINE)
    for m in inc_re.finditer(raw):
        inc_rel = m.group(1).strip()
        if not inc_rel or ".." in Path(inc_rel).parts:
            continue
        for root in search_roots:
            cand = os.path.abspath(os.path.join(root, inc_rel))
            if os.path.isfile(cand) and cand not in seen:
                seen.add(cand)
                resolved_headers.append(cand)
                break
    return resolved_headers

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

def _extract_c_assignments(body_text: str, start_line: int) -> list:
    assigns = []
    assign_re = re.compile(
        r"^\s*(?:(?:const|static|auto|struct|unsigned|signed)\s+)*"
        r"(?:[A-Za-z_][A-Za-z0-9_<>\[\]]*(?:\s*\*+|\s+))?"
        r"(?P<var>[*\(\)A-Za-z_][A-Za-z0-9_\.\->\[\]\*]*)\s*"
        r"(?P<op>(?:[+\-*/%&|^]|<<|>>)?=)(?!=)\s*(?P<expr>[^;]+);?"
    )
    for rel_idx, ln in enumerate(body_text.splitlines()):
        m = assign_re.match(ln)
        if not m:
            continue
        raw_t = m.group("var").strip()
        ids = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", raw_t)
        if not ids:
            continue
        assigns.append({
            "line": start_line + rel_idx,
            "target": ids[0],
            "raw_target": raw_t,
            "expr": m.group("expr").strip(),
        })
    return assigns


def extract_functions_from_file(file_path: str, include_dirs: list = None, definitions: list = None) -> list:
    """Parses all function definitions, calls, assignments, and return expressions using SemanticASTParser with -I/-D and regex fallback."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            raw_text = f.read()
    except Exception:
        return []

    is_c_like = file_path.lower().endswith((".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hxx", ".hh"))
    pp_text, pp_changed = (_apply_c_preprocessor_defs(raw_text, definitions) if (is_c_like and definitions) else (raw_text, False))

    if not pp_changed:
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

    clean_text = strip_c_comments(pp_text)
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
        brace_start = m.end() - 1  # Position of '{'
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
        brace_line = clean_text[:brace_start].count('\n') + 1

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
            "calls": calls,
            "assignments": _extract_c_assignments(body_text, brace_line),
        })

    return functions


_POLYGLOT_FUNC_RE = re.compile(
    r'(?:^[ \t]*(?:async\s+)?def\s+(?P<py_name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<py_args>[^)]*)\)(?:\s*->\s*[^:]+)?\s*:)|'
    r'(?:^[ \t]*func\s+(?:\([^)]+\)\s*)?(?P<go_name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<go_args>[^)]*)\))|'
    r'(?:^[ \t]*(?:export\s+)?(?:async\s+)?function\s+(?P<js_name>[a-zA-Z_$][a-zA-Z0-9_$]*)\s*\((?P<js_args>[^)]*)\)\s*\{)|'
    r'(?:^[ \t]*(?:const|let|var)\s+(?P<js_arrow_name>[a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s*)?\((?P<js_arrow_args>[^)]*)\)\s*(?::[^=]+)?=>\s*\{)|'
    r'(?:^[ \t]*(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(?P<rs_name>[a-zA-Z_][a-zA-Z0-9_]*)(?:<[^>]+>)?\s*\((?P<rs_args>[^)]*)\)[^{]*\{)|'
    r'(?:^[ \t]*(?!(?:func|def|function|fn|if|while|for|switch|return)\b)(?:(?:public|private|protected|internal)[ \t]+)?(?:(?:static|final|async|synchronized)[ \t]+)*[a-zA-Z0-9_<>\[\].,?]+(?:[ \t]+[a-zA-Z0-9_<>\[\].,?]+)*[ \t]+(?P<java_name>[a-zA-Z_][a-zA-Z0-9_]*)[ \t]*\((?P<java_args>[^)]*)\)(?:[ \t]*throws[ \t]+[^{\r\n]+)?[ \t]*\{)',
    re.MULTILINE
)


def _parse_polyglot_parameters(args_str: str, style: str) -> list:
    """Extracts structured parameter [{name, type}] across Python/Go/JS/TS/Java/Rust/PHP."""
    raw = (args_str or "").strip()
    if not raw or raw == "void":
        return []
    parts = split_call_args(raw)
    params = []

    if style == "go":
        # Support grouped Go params like `a, b string, c *int`
        pending_names = []
        for part in parts:
            p = part.strip()
            if not p:
                continue
            toks = p.split()
            if len(toks) == 1:
                pending_names.append(toks[0].lstrip("*&"))
            else:
                pname = toks[0].lstrip("*&")
                ptype = " ".join(toks[1:])
                for pn in pending_names:
                    params.append({"name": pn, "type": ptype})
                pending_names = []
                params.append({"name": pname, "type": ptype})
        for pn in pending_names:
            params.append({"name": pn, "type": "any"})
        return params

    for part in parts:
        p = part.strip()
        if not p:
            continue
        if style == "py":
            if p in ("*", "/"):
                continue
            no_def = p.split("=", 1)[0].strip()
            if ":" in no_def:
                pname, ptype = no_def.split(":", 1)
            else:
                pname, ptype = no_def, "Any"
            pname = pname.lstrip("*").strip()
            if pname in ("self", "cls", ""):
                continue
            params.append({"name": pname, "type": ptype.strip() or "Any"})
        elif style == "rs":
            if p in ("self", "&self", "&mut self", "mut self"):
                continue
            if ":" in p:
                lhs, ptype = p.split(":", 1)
                pname = re.sub(r"^(?:mut|ref)\s+", "", lhs.strip()).strip()
                params.append({"name": pname, "type": ptype.strip()})
            else:
                params.append({"name": p.strip(), "type": "any"})
        elif style in ("js", "js_arrow"):
            no_def = p.split("=", 1)[0].strip()
            if ":" in no_def:
                lhs, ptype = no_def.split(":", 1)
            else:
                lhs, ptype = no_def, "any"
            lhs = lhs.lstrip(".").strip()
            if lhs.startswith("{") and lhs.endswith("}"):
                for sub in split_call_args(lhs[1:-1]):
                    sname = sub.split(":", 1)[0].split("=", 1)[0].strip()
                    if sname:
                        params.append({"name": sname, "type": ptype.strip()})
            elif lhs:
                params.append({"name": lhs, "type": ptype.strip()})
        else:
            # Java / C# / PHP fallback
            no_def = p.split("=", 1)[0].strip()
            toks = no_def.split()
            if not toks:
                continue
            if len(toks) == 1:
                params.append({"name": toks[0].lstrip("$&*"), "type": "any"})
            else:
                pname = toks[-1].lstrip("$&*").rstrip("[]")
                ptype = " ".join(toks[:-1])
                params.append({"name": pname or f"arg_{len(params)}", "type": ptype})
    return params


def _extract_polyglot_functions(file_path: str) -> list:
    """Function, parameter, assignment, and callee extractor for Go, Python, Java, Rust, PHP, and JS/TS files."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            raw_text = f.read()
    except Exception:
        return []
    matches = list(_POLYGLOT_FUNC_RE.finditer(raw_text))
    functions = []
    assign_re = re.compile(
        r"^\s*(?:(?:const|let|var|mut|val)\s+)?([A-Za-z_$][A-Za-z0-9_$.]*)\s*(?::=|=)(?!=)\s*(.+?);?\s*$"
    )
    for idx, m in enumerate(matches):
        style = ""
        args_str = ""
        fname = ""
        for key, st in (
            ("py_name", "py"),
            ("go_name", "go"),
            ("js_name", "js"),
            ("js_arrow_name", "js_arrow"),
            ("rs_name", "rs"),
            ("java_name", "java"),
        ):
            if m.group(key):
                fname = m.group(key)
                style = st
                args_str = m.group(key.replace("_name", "_args")) or ""
                break
        if not fname or fname in KEYWORD_BLOCKLIST:
            continue
        start_char = m.start()
        end_char = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_text)
        start_line = raw_text[:start_char].count("\n") + 1
        end_line = max(start_line, raw_text[:end_char].count("\n"))
        body_text = raw_text[start_char:end_char]
        params = _parse_polyglot_parameters(args_str, style)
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
        assignments = []
        for rel_i, ln in enumerate(body_text.splitlines()):
            am = assign_re.match(ln)
            if am:
                tgt = am.group(1).strip()
                root_t = tgt.split(".")[0]
                if root_t not in KEYWORD_BLOCKLIST:
                    assignments.append({
                        "line": start_line + rel_i,
                        "target": root_t,
                        "raw_target": tgt,
                        "expr": am.group(2).strip(),
                    })
        functions.append({
            "name": fname,
            "file": os.path.abspath(file_path),
            "start_line": start_line,
            "end_line": end_line,
            "return_type": "auto",
            "parameters": params,
            "calls": calls,
            "assignments": assignments,
        })
    return functions


def build_call_graph(
    project_dir: str,
    source_files: list = None,
    include_dirs: list = None,
    definitions: list = None,
    per_file_flags: dict = None,
) -> tuple:
    """Builds a networkx.DiGraph of the whole project, applying sanitized -I/-D flags."""
    p = Path(project_dir).resolve()
    global_incs = list(include_dirs or [])
    global_defs = list(definitions or [])
    per_file_flags = dict(per_file_flags or {})

    if not source_files:
        source_files = []
        skip_parts = {"node_modules", ".git", "vendor", "dist", "build", "__pycache__", ".artex_cpg"}
        for ext in ["*.c", "*.cpp", "*.cc", "*.cxx", "*.go", "*.py", "*.java", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.php", "*.kt", "*.rs", "*.cs"]:
            for sf in p.rglob(ext):
                if any(part in skip_parts for part in sf.parts):
                    continue
                source_files.append(str(sf))

    G = nx.DiGraph()
    G.graph["include_dirs"] = global_incs
    G.graph["definitions"] = global_defs
    all_functions = {}  # node_key -> list of function nodes
    name_counts = {}
    parsed_funcs = []
    seen_parsed_files = set()
    included_headers_to_parse = []

    for sf in source_files:
        abs_sf = os.path.abspath(sf)
        seen_parsed_files.add(abs_sf)
        f_flags = per_file_flags.get(abs_sf, {})
        eff_incs = list(dict.fromkeys((f_flags.get("include_dirs") or []) + global_incs))
        eff_defs = list(dict.fromkeys((f_flags.get("definitions") or []) + global_defs))

        funcs = extract_functions_from_file(abs_sf, include_dirs=eff_incs, definitions=eff_defs)
        if not funcs and not abs_sf.endswith((".c", ".cpp", ".cc", ".cxx", ".h", ".hpp")):
            funcs = _extract_polyglot_functions(abs_sf)
        parsed_funcs.extend(funcs)

        if abs_sf.lower().endswith((".c", ".cpp", ".cc", ".cxx")) and eff_incs:
            for hdr in _resolve_included_headers(abs_sf, eff_incs, str(p)):
                if hdr not in seen_parsed_files:
                    included_headers_to_parse.append((hdr, eff_incs, eff_defs))

    for hdr, eff_incs, eff_defs in included_headers_to_parse:
        if hdr in seen_parsed_files:
            continue
        seen_parsed_files.add(hdr)
        hfuncs = extract_functions_from_file(hdr, include_dirs=eff_incs, definitions=eff_defs)
        parsed_funcs.extend(hfuncs)

    # Filter out pure C/C++ forward declarations (`void foo(...);`) so they never shadow real definitions
    _file_lines_cache = {}
    def _is_forward_decl(fn_obj: dict) -> bool:
        fpath = fn_obj.get("file", "")
        if not fpath.lower().endswith((".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hxx", ".hh")):
            return False
        if fn_obj.get("calls") or fn_obj.get("assignments") or fn_obj.get("returns"):
            return False
        s_l = int(fn_obj.get("start_line") or 0)
        e_l = int(fn_obj.get("end_line") or 0)
        if s_l <= 0 or e_l < s_l or (e_l - s_l) > 2:
            return False
        if fpath not in _file_lines_cache:
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as rf:
                    _file_lines_cache[fpath] = rf.read().splitlines()
            except Exception:
                _file_lines_cache[fpath] = []
        flines = _file_lines_cache[fpath]
        if not flines or e_l > len(flines):
            return False
        span_txt = " ".join(flines[s_l - 1:e_l]).strip()
        return span_txt.endswith(";") and "{" not in span_txt

    parsed_funcs = [fn for fn in parsed_funcs if not _is_forward_decl(fn)]
    for f in parsed_funcs:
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

    cc_info = parse_compile_commands(args.compile_commands, project_dir) if args.compile_commands else {
        "sources": [], "include_dirs": [], "definitions": [], "per_file": {}
    }

    G, all_functions = build_call_graph(
        project_dir,
        cc_info["sources"],
        include_dirs=cc_info["include_dirs"],
        definitions=cc_info["definitions"],
        per_file_flags=cc_info["per_file"],
    )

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
        "compile_flags": {
            "include_dirs": cc_info["include_dirs"],
            "definitions": cc_info["definitions"],
        },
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
        "entrypoints": entrypoints,
        "compile_flags": summary["compile_flags"],
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
