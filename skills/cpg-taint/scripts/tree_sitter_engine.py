#!/usr/bin/env python3
"""
tree_sitter_engine.py - Multi-Language Semantic AST, CFG & Call Graph Engine
Parses C, C++, Go, Python, and Java source files into unified, grammar-accurate
Abstract Syntax Trees, extracting function boundaries, parameters, pointer arithmetic,
branch conditions, and security-critical sinks.

Supports native tree-sitter bindings with pure semantic AST analyzer fallback.
"""

import os
import sys
import re
import ast
import json
import argparse
from pathlib import Path

# Try importing native tree-sitter bindings + language grammars if available
TREE_SITTER_AVAILABLE = False
_TS_PARSERS = {}
try:
    import tree_sitter
    TREE_SITTER_AVAILABLE = True
    try:
        import tree_sitter_languages
        for _l in ("c", "cpp", "go", "python", "java", "javascript", "typescript", "php", "rust"):
            try:
                _TS_PARSERS[_l] = tree_sitter_languages.get_parser(_l)
            except Exception:
                pass
    except ImportError:
        for _l, _mod_name, _fn_name in (
            ("c", "tree_sitter_c", "language"),
            ("cpp", "tree_sitter_cpp", "language"),
            ("go", "tree_sitter_go", "language"),
            ("python", "tree_sitter_python", "language"),
            ("java", "tree_sitter_java", "language"),
            ("javascript", "tree_sitter_javascript", "language"),
            ("typescript", "tree_sitter_typescript", "language_typescript"),
            ("php", "tree_sitter_php", "language_php"),
            ("rust", "tree_sitter_rust", "language"),
        ):
            try:
                _m = __import__(_mod_name)
                _lfn = getattr(_m, _fn_name, None) or getattr(_m, "language", None)
                if _lfn is None:
                    continue
                _lang_obj = tree_sitter.Language(_lfn())
                _p = tree_sitter.Parser(_lang_obj)
                _TS_PARSERS[_l] = _p
                if _l == "typescript":
                    _tsx_fn = getattr(_m, "language_tsx", None)
                    if _tsx_fn is not None:
                        _TS_PARSERS["tsx"] = tree_sitter.Parser(tree_sitter.Language(_tsx_fn()))
            except Exception:
                pass
except ImportError:
    TREE_SITTER_AVAILABLE = False

# Critical sink classification rules
CRITICAL_SINKS = {
    "memcpy": "MEMORY_CORRUPTION",
    "memmove": "MEMORY_CORRUPTION",
    "strcpy": "MEMORY_CORRUPTION",
    "strncpy": "MEMORY_CORRUPTION",
    "strcat": "MEMORY_CORRUPTION",
    "strncat": "MEMORY_CORRUPTION",
    "sprintf": "MEMORY_CORRUPTION",
    "vsprintf": "MEMORY_CORRUPTION",
    "gets": "MEMORY_CORRUPTION",
    "free": "USE_AFTER_FREE_HAZARD",
    "realloc": "MEMORY_CORRUPTION",
    "system": "CODE_EXECUTION",
    "popen": "CODE_EXECUTION",
    "execve": "CODE_EXECUTION",
    "execvp": "CODE_EXECUTION",
    "execl": "CODE_EXECUTION",
    "execv": "CODE_EXECUTION",
    "os.system": "CODE_EXECUTION",
    "subprocess.Popen": "CODE_EXECUTION",
    "subprocess.call": "CODE_EXECUTION",
    "Runtime.getRuntime().exec": "CODE_EXECUTION",
    "ProcessBuilder": "CODE_EXECUTION",
    "printf": "FORMAT_STRING",
    "fprintf": "FORMAT_STRING",
    "vprintf": "FORMAT_STRING",
    "readObject": "DESERIALIZATION",
    "pickle.loads": "DESERIALIZATION",
    "yaml.load": "DESERIALIZATION",
    "curl_easy_setopt": "SSRF_PIVOT",
}

LANGUAGE_EXTENSIONS = {
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".go": "go",
    ".py": "python",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".php": "php",
    ".rs": "rust",
    ".cs": "csharp",
}

def detect_language(file_path: str) -> str:
    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".tsx" and "tsx" in _TS_PARSERS:
        return "tsx"
    return LANGUAGE_EXTENSIONS.get(ext, "unknown")


def _split_top_level_args(args_str: str) -> list:
    """Splits comma-separated arguments while respecting (), [], {}, and string literals."""
    args = []
    cur = []
    depth = 0
    in_quote = ""
    i = 0
    while i < len(args_str):
        ch = args_str[i]
        if in_quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(args_str):
                i += 1
                cur.append(args_str[i])
            elif ch == in_quote:
                in_quote = ""
        elif ch in ('"', "'", "`"):
            in_quote = ch
            cur.append(ch)
        elif ch in ("(", "[", "{"):
            depth += 1
            cur.append(ch)
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            tok = "".join(cur).strip()
            if tok:
                args.append(tok)
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _extract_balanced_parens(text: str, open_idx: int) -> str:
    """Extracts substring inside balanced (...) starting at open_idx."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return ""
    depth = 0
    in_quote = ""
    i = open_idx
    while i < len(text):
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < len(text):
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
        elif ch in ('"', "'", "`"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
        i += 1
    return text[open_idx + 1:]

def find_matching_brace(code: str, open_idx: int) -> int:
    """Brace matcher that ignores braces inside string/char/backtick literals."""
    depth = 1
    i = open_idx + 1
    n = len(code)
    in_sq = in_dq = in_bt = False
    while i < n and depth > 0:
        ch = code[i]
        if ch == '\\' and (in_sq or in_dq):
            i += 2
            continue
        if ch == "'" and not in_dq and not in_bt:
            in_sq = not in_sq
        elif ch == '"' and not in_sq and not in_bt:
            in_dq = not in_dq
        elif ch == '`' and not in_sq and not in_dq:
            in_bt = not in_bt
        elif not in_sq and not in_dq and not in_bt:
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
        i += 1
    return i

def strip_comments(code: str, lang: str) -> str:
    """Strips comments while preserving newlines for line number fidelity."""
    if lang in ["c", "cpp", "java", "go", "javascript", "typescript", "php", "rust", "csharp", "kotlin"]:
        def replacer(match):
            s = match.group(0)
            if s.startswith('/'):
                return '\n' * s.count('\n')
            return s
        pattern = re.compile(
            r'//.*?$|/\*.*?\*/|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"',
            re.DOTALL | re.MULTILINE
        )
        return re.sub(pattern, replacer, code)
    elif lang == "python":
        def replacer_py(match):
            s = match.group(0)
            if s.startswith('#'):
                return ''
            return s
        pattern = re.compile(
            r'#.*?$|\'\'\'.*?\'\'\'|""".*?"""|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"',
            re.DOTALL | re.MULTILINE
        )
        return re.sub(pattern, replacer_py, code)
    return code

class SemanticASTParser:
    """
    Robust multi-language AST, CFG, and Call Graph analyzer.
    Extracts functions, parameter types, pointer arithmetic, control-flow branches,
    and critical sinks with exact line-level resolution.
    """

    def __init__(self, file_path: str, language: str = None):
        self.file_path = os.path.abspath(file_path)
        self.language = language or detect_language(file_path)
        self.lines = []
        self.raw_code = ""

    def parse(self) -> dict:
        if not os.path.exists(self.file_path):
            return {"error": f"File not found: {self.file_path}", "functions": []}

        try:
            with open(self.file_path, "r", encoding="utf-8", errors="replace") as f:
                self.raw_code = f.read()
                self.lines = self.raw_code.splitlines()
        except Exception as e:
            return {"error": f"Failed to read file: {e}", "functions": []}

        cleaned_code = strip_comments(self.raw_code, self.language)
        functions = self._parse_with_tree_sitter(self.raw_code)
        parse_backend = "tree_sitter"

        if functions is None:
            parse_backend = "ast_fallback"
            if self.language in ["c", "cpp"]:
                functions = self._parse_c_cpp(cleaned_code)
            elif self.language == "go":
                functions = self._parse_go(cleaned_code)
            elif self.language == "python":
                functions = self._parse_python_ast(self.raw_code)
            elif self.language in ["java", "kotlin", "csharp"]:
                functions = self._parse_java(cleaned_code)
            elif self.language in ["javascript", "typescript", "php", "rust"]:
                functions = self._parse_scoped_braces(cleaned_code, self.language)
            else:
                functions = self._parse_c_cpp(cleaned_code)

        call_graph = {}
        total_sinks = 0
        total_pointer_ops = 0

        for func in functions:
            callees = [c["callee"] for c in func.get("calls", [])]
            call_graph[func["name"]] = callees
            total_sinks += sum(1 for c in func.get("calls", []) if c.get("is_critical_sink"))
            total_pointer_ops += func.get("pointer_ops_count", 0)

        return {
            "file": self.file_path,
            "language": self.language,
            "parser_backend": parse_backend,
            "total_lines": len(self.lines),
            "functions": functions,
            "call_graph": call_graph,
            "total_sinks": total_sinks,
            "total_pointer_ops": total_pointer_ops
        }

    def _parse_with_tree_sitter(self, code: str):
        """Parse source via native tree_sitter parser bindings when installed."""
        ts_parser = _TS_PARSERS.get(self.language)
        if ts_parser is None and self.language == "tsx":
            ts_parser = _TS_PARSERS.get("typescript")
        if ts_parser is None:
            return None
        try:
            src_bytes = code.encode("utf-8", errors="replace")
            tree = ts_parser.parse(src_bytes)
            root = tree.root_node
        except Exception:
            return None

        FUNC_NODE_TYPES = {
            "function_definition", "function_declaration", "method_declaration",
            "method_definition", "function_item", "arrow_function",
        }
        CALL_NODE_TYPES = {
            "call_expression", "call", "method_invocation", "macro_invocation",
        }
        ASSIGN_NODE_TYPES = {
            "assignment_expression", "assignment", "augmented_assignment",
            "augmented_assignment_expression", "short_var_declaration",
            "init_declarator", "variable_declarator",
        }
        BRANCH_NODE_TYPES = {
            "if_statement", "while_statement", "for_statement", "for_in_statement",
            "switch_statement", "elif_clause", "try_statement", "except_clause",
        }

        def node_text(n):
            return src_bytes[n.start_byte:n.end_byte].decode("utf-8", errors="replace")

        def extract_fn_name(fn_node):
            for ch in fn_node.children:
                if ch.type in ("identifier", "field_identifier", "property_identifier", "name"):
                    return node_text(ch).strip()
                if ch.type in ("function_declarator", "pointer_declarator"):
                    sub_name = extract_fn_name(ch)
                    if sub_name:
                        return sub_name
                if ch.type == "qualified_identifier":
                    return node_text(ch).split("::")[-1].strip()
            # Resolve arrow/anonymous function name from parent variable_declarator / pair / assignment
            parent = getattr(fn_node, "parent", None)
            if parent is not None:
                if parent.type in ("variable_declarator", "pair", "assignment_expression", "public_field_definition"):
                    for ch in parent.children:
                        if ch == fn_node:
                            break
                        if ch.type in ("identifier", "property_identifier", "string", "member_expression"):
                            raw_n = node_text(ch).strip().strip("\"'")
                            if raw_n:
                                return raw_n.split(".")[-1]
            if fn_node.type == "arrow_function":
                return f"arrow_L{fn_node.start_point[0] + 1}"
            return ""

        def extract_params(fn_node):
            params = []
            for ch in fn_node.children:
                if ch.type in ("parameter_list", "parameters", "formal_parameters"):
                    for p in ch.children:
                        if p.type in ("parameter_declaration", "typed_parameter", "formal_parameter", "required_parameter"):
                            ptxt = node_text(p).strip()
                            toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", ptxt)
                            pname = toks[-1] if toks else ""
                            if pname and pname not in ("self", "cls", "void"):
                                params.append({
                                    "name": pname,
                                    "type": ptxt,
                                    "is_pointer": ("*" in ptxt or "&" in ptxt or "[]" in ptxt),
                                })
                        elif p.type == "identifier":
                            pn = node_text(p).strip()
                            if pn not in ("self", "cls", "void"):
                                params.append({"name": pn, "type": "any", "is_pointer": False})
                elif ch.type in ("function_declarator", "pointer_declarator"):
                    params.extend(extract_params(ch))
            return params

        functions = []

        def walk_fn(fn_node):
            fname = extract_fn_name(fn_node)
            if not fname or fname in ("if", "while", "for", "switch", "catch"):
                return
            start_line = fn_node.start_point[0] + 1
            end_line = fn_node.end_point[0] + 1
            params = extract_params(fn_node)
            calls, branches, assignments, pointer_ops, returns = [], [], [], [], []
            complexity = 1

            def walk_body(node):
                nonlocal complexity
                if node != fn_node and node.type in FUNC_NODE_TYPES:
                    return
                nt = node.type
                ln = node.start_point[0] + 1
                if nt in BRANCH_NODE_TYPES:
                    complexity += 1
                    branches.append({"line": ln, "type": nt.split("_")[0], "condition": node_text(node).splitlines()[0][:160]})
                elif nt in CALL_NODE_TYPES:
                    raw_c = node_text(node)
                    callee = raw_c.split("(", 1)[0].strip()
                    callee_short = callee.split("->")[-1].split(".")[-1].split("::")[-1]
                    if callee and callee_short not in ("if", "while", "for", "switch", "return", "sizeof", "typeof"):
                        args_part = raw_c[raw_c.find("(") + 1:raw_c.rfind(")")] if "(" in raw_c and ")" in raw_c else ""
                        args = _split_top_level_args(args_part)
                        is_sink = callee in CRITICAL_SINKS or callee_short in CRITICAL_SINKS
                        sclass = CRITICAL_SINKS.get(callee) or CRITICAL_SINKS.get(callee_short, "")
                        calls.append({
                            "callee": callee,
                            "line": ln,
                            "args": args,
                            "raw_call": raw_c[:240],
                            "is_critical_sink": is_sink,
                            "sink_class": sclass,
                        })
                elif nt in ASSIGN_NODE_TYPES:
                    txt = node_text(node).strip().rstrip(";")
                    m_op = re.match(r"^(?:const\s+|static\s+|auto\s+|var\s+|let\s+|(?:struct\s+)?[A-Za-z_][A-Za-z0-9_<>\s\*]+\s+)?([*\(\)A-Za-z_][A-Za-z0-9_\.\->\[\]\*]*)\s*(?:\+|-|\*|/|%|&|\||<<|>>)?=(?!=)\s*(.+)$", txt, re.DOTALL)
                    if m_op:
                        lhs_raw = m_op.group(1).strip()
                        lhs_root = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", lhs_raw)
                        if lhs_root:
                            assignments.append({"line": ln, "target": lhs_root[0], "raw_target": lhs_raw, "expr": m_op.group(2).strip()})
                elif nt in ("pointer_expression", "subscript_expression", "field_expression") and self.language in ("c", "cpp"):
                    pointer_ops.append({"line": ln, "expr": node_text(node)[:80], "type": "INDEXING" if nt == "subscript_expression" else "ARITHMETIC"})
                elif nt == "return_statement":
                    returns.append({"line": ln, "expr": node_text(node).strip()})

                for ch in node.children:
                    walk_body(ch)

            walk_body(fn_node)
            is_ep = fname in ("main", "LLVMFuzzerTestOneInput", "fuzzerTestOneInput") or fname.startswith(("Test", "handle_", "route_", "api_"))
            functions.append({
                "uid": f"{self.file_path}::::{fname}:{start_line}",
                "enclosing_class": "",
                "name": fname,
                "file": self.file_path,
                "start_line": start_line,
                "end_line": end_line,
                "return_type": "auto",
                "parameters": params,
                "is_entrypoint": is_ep,
                "cyclomatic_complexity": complexity,
                "pointer_ops_count": len(pointer_ops),
                "pointer_ops": pointer_ops,
                "calls": calls,
                "branches": branches,
                "assignments": assignments,
                "returns": returns,
            })

        def collect(node):
            if node.type in FUNC_NODE_TYPES:
                walk_fn(node)
            for ch in node.children:
                collect(ch)

        collect(root)
        return functions if functions else None

    # -------------------------------------------------------------
    # C / C++ AST Parser
    # -------------------------------------------------------------
    def _parse_c_cpp(self, code: str) -> list:
        functions = []
        pattern = re.compile(
            r'(?P<ret>(?:(?:extern\s+|static\s+|inline\s+|virtual\s+|const\s+|unsigned\s+|signed\s+|struct\s+|enum\s+)*'
            r'[a-zA-Z_][a-zA-Z0-9_:<>\s]*\s*(?:\*+\s*|\s+)))\s*'
            r'(?P<name>[a-zA-Z_][a-zA-Z0-9_:]*)\s*'
            r'\((?P<params>[^)]*)\)\s*'
            r'(?P<qualifiers>(?:const|override|noexcept|\s+)*)\s*\{',
            re.MULTILINE
        )

        for match in pattern.finditer(code):
            func_name = match.group('name').strip()
            ret_type = match.group('ret').strip()
            params_str = match.group('params').strip()
            start_pos = match.start()
            start_line = code[:start_pos].count('\n') + 1

            if func_name in ["if", "while", "for", "switch", "catch"]:
                continue

            # Find matching closing brace safely ignoring string literals
            brace_idx = match.end() - 1
            brace_line = code[:brace_idx].count('\n') + 1
            end_pos = find_matching_brace(code, brace_idx)
            end_line = code[:end_pos].count('\n') + 1

            body = code[brace_idx+1:end_pos-1]
            func_dict = self._analyze_func_body(func_name, ret_type, params_str, body, brace_line, end_line, "c")
            functions.append(func_dict)

        return functions

    # -------------------------------------------------------------
    # Java AST Parser
    # -------------------------------------------------------------
    def _parse_java(self, code: str) -> list:
        functions = []
        pattern = re.compile(
            r'(?P<mods>(?:(?:public|protected|private|static|final|abstract|synchronized|native)\s+)*)'
            r'(?P<ret>[a-zA-Z_?][a-zA-Z0-9_.<>\[\],\s?]*?)\s+'
            r'(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*'
            r'\((?P<params>[^)]*)\)\s*'
            r'(?:throws\s+[a-zA-Z0-9_.,\s]+)?\s*\{',
            re.MULTILINE
        )

        for match in pattern.finditer(code):
            func_name = match.group('name').strip()
            ret_type = match.group('ret').strip()
            params_str = match.group('params').strip()
            start_pos = match.start()
            start_line = code[:start_pos].count('\n') + 1

            if func_name in ["if", "while", "for", "switch", "catch"]:
                continue

            brace_idx = match.end() - 1
            end_pos = find_matching_brace(code, brace_idx)
            end_line = code[:end_pos].count('\n') + 1

            body = code[brace_idx+1:end_pos-1]
            func_dict = self._analyze_func_body(func_name, ret_type, params_str, body, start_line, end_line, self.language)
            functions.append(func_dict)

        return functions

    def _parse_scoped_braces(self, code: str, lang: str) -> list:
        """Brace-balanced AST function extraction for JS/TS/PHP/Rust."""
        functions = []
        if lang == "rust":
            pat = re.compile(r'(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]+>)?\s*\((?P<params>[^)]*)\)(?:\s*->\s*(?P<ret>[^{]+))?\s*\{', re.M)
        elif lang == "php":
            pat = re.compile(r'(?:(?:public|protected|private|static)\s+)*function\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<params>[^)]*)\)[^{]*\{', re.M)
        else:
            pat = re.compile(r'(?:async\s+)?function\s*\*?\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*\((?P<params>[^)]*)\)[^{]*\{|(?:const|let|var)\s+(?P<aname>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\((?P<aparams>[^)]*)\)\s*=>\s*\{', re.M)
        for m in pat.finditer(code):
            gd = m.groupdict()
            name = (gd.get("name") or gd.get("aname") or "").strip()
            params_str = (gd.get("params") or gd.get("aparams") or "").strip()
            ret_type = (gd.get("ret") or "any").strip()
            if not name or name in ("if", "while", "for", "switch", "catch"):
                continue
            start_line = code[:m.start()].count('\n') + 1
            brace_idx = m.end() - 1
            end_pos = find_matching_brace(code, brace_idx)
            end_line = code[:end_pos].count('\n') + 1
            body = code[brace_idx+1:end_pos-1]
            functions.append(self._analyze_func_body(name, ret_type, params_str, body, start_line, end_line, lang))
        return functions

    # -------------------------------------------------------------
    # Go AST Parser
    # -------------------------------------------------------------
    def _parse_go(self, code: str) -> list:
        functions = []
        pattern = re.compile(
            r'func\s+(?:\((?P<recv>[^)]+)\)\s+)?(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<params>[^)]*)\)\s*(?P<ret>[^{]*)\{',
            re.MULTILINE
        )

        for match in pattern.finditer(code):
            func_name = match.group('name').strip()
            params_str = match.group('params').strip()
            ret_type = match.group('ret').strip() or "void"
            start_pos = match.start()
            start_line = code[:start_pos].count('\n') + 1

            brace_idx = match.end() - 1
            end_pos = find_matching_brace(code, brace_idx)
            end_line = code[:end_pos].count('\n') + 1

            body = code[brace_idx+1:end_pos-1]
            func_dict = self._analyze_func_body(func_name, ret_type, params_str, body, start_line, end_line, "go")
            functions.append(func_dict)

        return functions

    # -------------------------------------------------------------
    # Python AST Parser (Stdlib ast module with regex fallback)
    # -------------------------------------------------------------
    def _parse_python_ast(self, raw_code: str) -> list:
        try:
            tree = ast.parse(raw_code, filename=self.file_path)
        except SyntaxError:
            return self._parse_python(strip_comments(raw_code, "python"))

        functions = []

        def attr_name(node) -> str:
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                left = attr_name(node.value)
                return f"{left}.{node.attr}" if left else node.attr
            return ""

        class ClassTracker(ast.NodeVisitor):
            def __init__(self, outer):
                self.outer = outer
                self.class_stack = []

            def visit_ClassDef(self, node: ast.ClassDef):
                self.class_stack.append(node.name)
                self.generic_visit(node)
                self.class_stack.pop()

            def _handle_fn(self, node):
                enc_cls = ".".join(self.class_stack)
                start_line = node.lineno
                end_line = getattr(node, "end_lineno", start_line)
                params = []
                for arg in node.args.args + node.args.kwonlyargs:
                    if arg.arg in ("self", "cls"):
                        continue
                    ann = ast.unparse(arg.annotation) if getattr(arg, "annotation", None) and hasattr(ast, "unparse") else "Any"
                    params.append({"name": arg.arg, "type": ann, "is_pointer": False})
                calls, branches, assignments = [], [], []
                complexity = 1
                # Walk AST in deterministic source execution order (CFG statement order, never unordered set walk)
                def _visit_cfg_stmt(st):
                    if isinstance(st, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler)):
                        nonlocal complexity
                        complexity += 1
                        cond_s = ast.unparse(st.test) if hasattr(st, "test") and hasattr(ast, "unparse") else type(st).__name__
                        branches.append({"line": getattr(st, "lineno", start_line), "type": type(st).__name__.lower(), "condition": cond_s})
                    elif isinstance(st, ast.BoolOp):
                        complexity += max(1, len(st.values) - 1)
                    elif isinstance(st, ast.Call):
                        callee = attr_name(st.func)
                        if callee:
                            args_s = [ast.unparse(a) if hasattr(ast, "unparse") else "" for a in st.args]
                            is_sink = callee in CRITICAL_SINKS or callee.split(".")[-1] in CRITICAL_SINKS
                            sclass = CRITICAL_SINKS.get(callee) or CRITICAL_SINKS.get(callee.split(".")[-1], "")
                            calls.append({
                                "callee": callee,
                                "line": getattr(st, "lineno", start_line),
                                "args": args_s,
                                "raw_call": ast.unparse(st) if hasattr(ast, "unparse") else f"{callee}()",
                                "is_critical_sink": is_sink,
                                "sink_class": sclass,
                            })
                    elif isinstance(st, ast.Assign):
                        rhs = ast.unparse(st.value) if hasattr(st, "unparse") else ""
                        for tgt in st.targets:
                            tname = attr_name(tgt)
                            if tname:
                                root_var = tname.split(".")[0].split("[")[0]
                                assignments.append({"line": getattr(st, "lineno", start_line), "target": root_var, "raw_target": tname, "expr": rhs})
                    elif isinstance(st, ast.AugAssign):
                        rhs = ast.unparse(st.value) if hasattr(ast, "unparse") else ""
                        tname = attr_name(st.target)
                        if tname:
                            root_var = tname.split(".")[0].split("[")[0]
                            assignments.append({"line": getattr(st, "lineno", start_line), "target": root_var, "raw_target": tname, "expr": rhs})
                    elif isinstance(st, ast.AnnAssign) and st.value is not None:
                        rhs = ast.unparse(st.value) if hasattr(ast, "unparse") else ""
                        tname = attr_name(st.target)
                        if tname:
                            root_var = tname.split(".")[0].split("[")[0]
                            assignments.append({"line": getattr(st, "lineno", start_line), "target": root_var, "raw_target": tname, "expr": rhs})
                    elif isinstance(st, (ast.Try, ast.With)):
                        complexity += 1
                        branches.append({"line": getattr(st, "lineno", start_line), "type": type(st).__name__.lower(), "condition": type(st).__name__})
                    for child in ast.iter_child_nodes(st):
                        _visit_cfg_stmt(child)

                for body_stmt in node.body:
                    _visit_cfg_stmt(body_stmt)
                ret_t = ast.unparse(node.returns) if getattr(node, "returns", None) and hasattr(ast, "unparse") else "None"
                uid = f"{self.outer.file_path}::{enc_cls}::{node.name}:{start_line}"
                functions.append({
                    "uid": uid,
                    "enclosing_class": enc_cls,
                    "name": node.name,
                    "file": self.outer.file_path,
                    "start_line": start_line,
                    "end_line": end_line,
                    "return_type": ret_t,
                    "parameters": params,
                    "is_entrypoint": node.name in ("main", "LLVMFuzzerTestOneInput", "fuzzerTestOneInput") or node.name.startswith(("Test", "handle_", "route_", "api_")),
                    "cyclomatic_complexity": complexity,
                    "pointer_ops_count": 0,
                    "pointer_ops": [],
                    "calls": calls,
                    "branches": branches,
                    "assignments": assignments,
                })

            def visit_FunctionDef(self, node):
                self._handle_fn(node)

            def visit_AsyncFunctionDef(self, node):
                self._handle_fn(node)

        ClassTracker(self).visit(tree)
        return functions

    # -------------------------------------------------------------
    # Python AST Parser
    # -------------------------------------------------------------
    def _parse_python(self, code: str) -> list:
        functions = []
        pattern = re.compile(
            r'^[ \t]*def\s+(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<params>[^)]*)\)(?:\s*->\s*(?P<ret>[^:]+))?:',
            re.MULTILINE
        )

        lines = code.splitlines()
        for idx, line in enumerate(lines):
            match = pattern.match(line)
            if match:
                func_name = match.group('name')
                params_str = match.group('params').strip()
                ret_type = match.group('ret') or "None"
                start_line = idx + 1

                # Determine indentation level
                base_indent = len(line) - len(line.lstrip())
                body_lines = []
                end_line = start_line

                for j in range(idx + 1, len(lines)):
                    cur_line = lines[j]
                    if not cur_line.strip():
                        body_lines.append("")
                        continue
                    cur_indent = len(cur_line) - len(cur_line.lstrip())
                    if cur_indent <= base_indent:
                        break
                    body_lines.append(cur_line)
                    end_line = j + 1

                body = "\n".join(body_lines)
                func_dict = self._analyze_func_body(func_name, ret_type, params_str, body, start_line, end_line, "python")
                functions.append(func_dict)

        return functions

    # -------------------------------------------------------------
    # Function Body Semantic & CFG Analysis
    # -------------------------------------------------------------
    def _analyze_func_body(self, name: str, ret_type: str, params_str: str, body: str, start_line: int, end_line: int, lang: str) -> dict:
        parameters = self._parse_parameters(params_str, lang)
        calls = []
        pointer_ops = []
        branches = []
        assignments = []
        cyclomatic_complexity = 1  # Base complexity

        # Split body into lines with relative line numbers
        body_lines = body.splitlines()

        # Call pattern: ident(...)
        call_re = re.compile(r'\b(?P<callee>[a-zA-Z_][a-zA-Z0-9_.:]*)\s*\((?P<args>[^;{}]*)\)')
        # Pointer arithmetic: ptr + idx, ptr - idx, *(p++), *p, p->member
        ptr_arith_re = re.compile(r'(?:\*\s*\([a-zA-Z_][a-zA-Z0-9_]*\s*[\+\-]\s*[^)]+\)|\b[a-zA-Z_][a-zA-Z0-9_]*\s*[\+\-]=\s*[a-zA-Z0-9_]+|\b[a-zA-Z_][a-zA-Z0-9_]*\s*[\+\-]\s*[a-zA-Z0-9_]+|\b[a-zA-Z_][a-zA-Z0-9_]*\[[^\]]+\])')
        # Branch detection (balanced parens to support nested calls like `if ((a = f(x)) != NULL)`)
        branch_re = re.compile(r'\b(?P<type>if|while|for|switch|elif)\s*\(|\bfor\s+.*\bin\b')
        # Assignment detection: var = expr
        assign_re = re.compile(
            r'^\s*(?:(?:const|static|auto|var|let|struct)\s+)?'
            r'(?:[A-Za-z_][A-Za-z0-9_<>\[\]]*(?:\s*\*+|\s+))?'
            r'(?P<var>[*\(\)A-Za-z_][A-Za-z0-9_\.\->\[\]\*]*)\s*'
            r'(?P<op>(?:[:+\-*/%&|^]|<<|>>)?=)(?!=)\s*(?P<expr>[^;]+);?'
        )

        for rel_idx, line in enumerate(body_lines):
            abs_line = start_line + rel_idx
            stripped = line.strip()
            if not stripped:
                continue

            # 1. Branch analysis (Cyclomatic complexity)
            b_match = branch_re.search(stripped)
            if b_match:
                cyclomatic_complexity += 1
                b_type = b_match.group('type') if b_match.groupdict().get('type') else "for"
                paren_pos = stripped.find("(", b_match.start())
                b_cond = _extract_balanced_parens(stripped, paren_pos) if paren_pos >= 0 else stripped
                branches.append({
                    "line": abs_line,
                    "type": b_type,
                    "condition": (b_cond or stripped).strip()
                })
            # Count logical AND/OR inside conditions
            cyclomatic_complexity += stripped.count('&&') + stripped.count('||')

            # 2. Call expressions & Critical Sinks
            for c_match in call_re.finditer(stripped):
                callee = c_match.group('callee')
                if callee in ["if", "while", "for", "switch", "return", "sizeof", "typeof"]:
                    continue
                paren_idx = stripped.find("(", c_match.start())
                args_str = _extract_balanced_parens(stripped, paren_idx).strip()
                args = _split_top_level_args(args_str)
                short_callee = callee.split(".")[-1].split("::")[-1]
                is_sink = callee in CRITICAL_SINKS or short_callee in CRITICAL_SINKS
                sink_class = CRITICAL_SINKS.get(callee) or CRITICAL_SINKS.get(short_callee, "")

                calls.append({
                    "callee": callee,
                    "line": abs_line,
                    "args": args,
                    "raw_call": f"{callee}({args_str})",
                    "is_critical_sink": is_sink,
                    "sink_class": sink_class
                })

            # 3. Pointer arithmetic operations (C/C++)
            if lang in ["c", "cpp"]:
                for p_match in ptr_arith_re.finditer(stripped):
                    op_expr = p_match.group(0)
                    op_type = "INDEXING" if '[' in op_expr else "ARITHMETIC"
                    pointer_ops.append({
                        "line": abs_line,
                        "expr": op_expr,
                        "type": op_type
                    })

            # 4. Assignments & def-use tracking (split statements outside parens/quotes so `for (int i=0; ...)` stays intact)
            if not re.match(r"^\s*for\s*\(", stripped):
                stmt_parts = []
                cur_s = []
                p_dep = 0
                in_q = ""
                for ch_s in stripped:
                    if in_q:
                        cur_s.append(ch_s)
                        if ch_s == in_q:
                            in_q = ""
                    elif ch_s in ('"', "'"):
                        in_q = ch_s
                        cur_s.append(ch_s)
                    elif ch_s == "(":
                        p_dep += 1
                        cur_s.append(ch_s)
                    elif ch_s == ")":
                        p_dep = max(0, p_dep - 1)
                        cur_s.append(ch_s)
                    elif ch_s == ";" and p_dep == 0:
                        stmt_parts.append("".join(cur_s))
                        cur_s = []
                    else:
                        cur_s.append(ch_s)
                if cur_s:
                    stmt_parts.append("".join(cur_s))

                for stmt_part in stmt_parts:
                    stmt_s = stmt_part.strip()
                    if not stmt_s:
                        continue
                    a_match = assign_re.search(stmt_s)
                    if a_match:
                        raw_tgt = a_match.group('var').strip()
                        root_ids = re.findall(r'[a-zA-Z_][a-zA-Z0-9_]*', raw_tgt)
                        root_var = root_ids[0] if root_ids else raw_tgt
                        assignments.append({
                            "line": abs_line,
                            "target": root_var,
                            "raw_target": raw_tgt,
                            "is_compound": a_match.group('op') not in ("=", ":="),
                            "expr": a_match.group('expr').strip()
                        })

        is_entrypoint = name in ["main", "LLVMFuzzerTestOneInput", "fuzzerTestOneInput"] or name.startswith("Test")
        uid = f"{self.file_path}::::{name}:{start_line}"

        return {
            "uid": uid,
            "enclosing_class": "",
            "name": name,
            "file": self.file_path,
            "start_line": start_line,
            "end_line": end_line,
            "return_type": ret_type.strip(),
            "parameters": parameters,
            "is_entrypoint": is_entrypoint,
            "cyclomatic_complexity": cyclomatic_complexity,
            "pointer_ops_count": len(pointer_ops),
            "pointer_ops": pointer_ops,
            "calls": calls,
            "branches": branches,
            "assignments": assignments
        }

    def _parse_parameters(self, params_str: str, lang: str) -> list:
        if not params_str or params_str == "void":
            return []
        params = []
        for part in params_str.split(','):
            part = part.strip()
            if not part:
                continue
            if lang in ["c", "cpp"]:
                tokens = part.split()
                if not tokens:
                    continue
                name = tokens[-1].replace('*', '').replace('&', '').strip()
                p_type = " ".join(tokens[:-1]) if len(tokens) > 1 else tokens[0]
                is_ptr = '*' in part or '&' in part or '[' in part
                params.append({"name": name, "type": p_type, "is_pointer": is_ptr})
            elif lang == "go":
                tokens = part.split()
                if len(tokens) >= 2:
                    name = tokens[0]
                    p_type = tokens[1]
                    is_ptr = p_type.startswith('*') or p_type.startswith('[]')
                    params.append({"name": name, "type": p_type, "is_pointer": is_ptr})
                else:
                    params.append({"name": part, "type": "any", "is_pointer": False})
            elif lang == "java":
                tokens = part.split()
                if len(tokens) >= 2:
                    name = tokens[-1]
                    p_type = " ".join(tokens[:-1])
                    is_ptr = '[' in p_type or p_type not in ["int", "long", "byte", "char", "boolean", "float", "double"]
                    params.append({"name": name, "type": p_type, "is_pointer": is_ptr})
            elif lang == "python":
                name = part.split(':')[0].split('=')[0].strip()
                p_type = part.split(':')[1].strip() if ':' in part else "Any"
                params.append({"name": name, "type": p_type, "is_pointer": False})
        return params

def parse_project_ast(project_dir: str, target_lang: str = None) -> dict:
    """Scans and extracts semantic AST across all supported files in project_dir."""
    project_dir = os.path.abspath(project_dir)
    results = {
        "project_dir": project_dir,
        "files_analyzed": 0,
        "functions_extracted": 0,
        "critical_sinks_found": 0,
        "all_functions": [],
        "call_graph": {},
        "entrypoints": []
    }

    for root, dirnames, files in os.walk(project_dir):
        # Skip non-first-party build/dependency/vendor directories cleanly
        dirnames[:] = [
            d for d in dirnames
            if d not in (".git", "node_modules", "vendor", "dist", "build", "target", "__pycache__", ".venv", "venv")
            and not d.startswith(".artex_")
        ]
        for file in files:
            file_path = os.path.join(root, file)
            lang = detect_language(file_path)
            if lang == "unknown":
                continue
            if target_lang and target_lang != "auto" and lang != target_lang:
                continue

            parser = SemanticASTParser(file_path, lang)
            res = parser.parse()
            if "error" in res or not res.get("functions"):
                continue

            results["files_analyzed"] += 1
            for f in res["functions"]:
                results["functions_extracted"] += 1
                results["all_functions"].append(f)
                if f.get("is_entrypoint"):
                    results["entrypoints"].append(f["name"])

            for caller, callees in res.get("call_graph", {}).items():
                if caller not in results["call_graph"]:
                    results["call_graph"][caller] = []
                results["call_graph"][caller].extend(callees)
            results["critical_sinks_found"] += res.get("total_sinks", 0)

    return results

def main():
    parser = argparse.ArgumentParser(description="Multi-Language Semantic AST, CFG & Call Graph Engine")
    parser.add_argument("--file", help="Path to single source file to parse")
    parser.add_argument("--dir", help="Path to project directory to parse")
    parser.add_argument("--lang", choices=["c", "cpp", "go", "python", "java", "kotlin", "javascript", "typescript", "php", "rust", "csharp", "auto"], default="auto", help="Filter target language")
    parser.add_argument("--out-json", help="Path to write output JSON")

    args = parser.parse_args()

    if args.file:
        file_path = os.path.abspath(args.file)
        lang = None if args.lang == "auto" else args.lang
        engine = SemanticASTParser(file_path, lang)
        ast_result = engine.parse()
    elif args.dir:
        ast_result = parse_project_ast(args.dir, args.lang)
    else:
        sys.stderr.write("Error: Must specify either --file or --dir\n")
        sys.exit(1)

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(ast_result, f, indent=2)

    # Print summary status to stdout
    summary = {
        "status": "success",
        "file": args.file or "",
        "dir": args.dir or "",
        "tree_sitter_native": TREE_SITTER_AVAILABLE,
        "functions_count": len(ast_result.get("functions", [])) if "functions" in ast_result else ast_result.get("functions_extracted", 0),
        "critical_sinks": ast_result.get("total_sinks", 0) if "total_sinks" in ast_result else ast_result.get("critical_sinks_found", 0),
        "entrypoints": ast_result.get("entrypoints", [])
    }
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()
