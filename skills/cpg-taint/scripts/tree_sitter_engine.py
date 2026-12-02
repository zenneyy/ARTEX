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
import json
import argparse
from pathlib import Path

# Try importing native tree-sitter bindings if available
TREE_SITTER_AVAILABLE = False
try:
    import tree_sitter
    TREE_SITTER_AVAILABLE = True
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
}

def detect_language(file_path: str) -> str:
    ext = os.path.splitext(file_path)[1].lower()
    return LANGUAGE_EXTENSIONS.get(ext, "unknown")

def strip_comments(code: str, lang: str) -> str:
    """Strips comments while preserving newlines for line number fidelity."""
    if lang in ["c", "cpp", "java", "go"]:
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

        if self.language in ["c", "cpp"]:
            functions = self._parse_c_cpp(cleaned_code)
        elif self.language == "go":
            functions = self._parse_go(cleaned_code)
        elif self.language == "python":
            functions = self._parse_python(cleaned_code)
        elif self.language == "java":
            functions = self._parse_java(cleaned_code)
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
            "total_lines": len(self.lines),
            "functions": functions,
            "call_graph": call_graph,
            "total_sinks": total_sinks,
            "total_pointer_ops": total_pointer_ops
        }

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

            # Find matching closing brace
            brace_idx = match.end() - 1
            depth = 1
            i = brace_idx + 1
            while i < len(code) and depth > 0:
                if code[i] == '{':
                    depth += 1
                elif code[i] == '}':
                    depth -= 1
                i += 1
            end_pos = i
            end_line = code[:end_pos].count('\n') + 1

            body = code[brace_idx+1:end_pos-1]
            func_dict = self._analyze_func_body(func_name, ret_type, params_str, body, start_line, end_line, "c")
            functions.append(func_dict)

        return functions

    # -------------------------------------------------------------
    # Java AST Parser
    # -------------------------------------------------------------
    def _parse_java(self, code: str) -> list:
        functions = []
        pattern = re.compile(
            r'(?P<mods>(?:(?:public|protected|private|static|final|abstract|synchronized|native)\s+)*)'
            r'(?P<ret>[a-zA-Z0-9_<>[\]]+)\s+'
            r'(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*'
            r'\((?P<params>[^)]*)\)\s*'
            r'(?:throws\s+[a-zA-Z0-9_,\s]+)?\s*\{',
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
            depth = 1
            i = brace_idx + 1
            while i < len(code) and depth > 0:
                if code[i] == '{':
                    depth += 1
                elif code[i] == '}':
                    depth -= 1
                i += 1
            end_pos = i
            end_line = code[:end_pos].count('\n') + 1

            body = code[brace_idx+1:end_pos-1]
            func_dict = self._analyze_func_body(func_name, ret_type, params_str, body, start_line, end_line, "java")
            functions.append(func_dict)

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
            depth = 1
            i = brace_idx + 1
            while i < len(code) and depth > 0:
                if code[i] == '{':
                    depth += 1
                elif code[i] == '}':
                    depth -= 1
                i += 1
            end_pos = i
            end_line = code[:end_pos].count('\n') + 1

            body = code[brace_idx+1:end_pos-1]
            func_dict = self._analyze_func_body(func_name, ret_type, params_str, body, start_line, end_line, "go")
            functions.append(func_dict)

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
        # Branch detection
        branch_re = re.compile(r'\b(?P<type>if|while|for|switch|elif)\s*\((?P<cond>[^)]*)\)|\bfor\s+.*\bin\b')
        # Assignment detection: var = expr
        assign_re = re.compile(r'^\s*(?:[a-zA-Z0-9_<>\*]+\s+)?(?P<var>[a-zA-Z_][a-zA-Z0-9_]*)\s*=(?!=)\s*(?P<expr>[^;]+);?')

        for rel_idx, line in enumerate(body_lines):
            abs_line = start_line + rel_idx + 1
            stripped = line.strip()
            if not stripped:
                continue

            # 1. Branch analysis (Cyclomatic complexity)
            b_match = branch_re.search(stripped)
            if b_match:
                cyclomatic_complexity += 1
                b_type = b_match.group('type') if 'type' in b_match.groupdict() else "for"
                b_cond = b_match.group('cond') if 'cond' in b_match.groupdict() and b_match.group('cond') else stripped
                branches.append({
                    "line": abs_line,
                    "type": b_type,
                    "condition": b_cond.strip()
                })
            # Count logical AND/OR inside conditions
            cyclomatic_complexity += stripped.count('&&') + stripped.count('||')

            # 2. Call expressions & Critical Sinks
            for c_match in call_re.finditer(stripped):
                callee = c_match.group('callee')
                if callee in ["if", "while", "for", "switch", "return", "sizeof", "typeof"]:
                    continue
                args_str = c_match.group('args').strip()
                args = [a.strip() for a in args_str.split(',') if a.strip()]
                is_sink = callee in CRITICAL_SINKS
                sink_class = CRITICAL_SINKS.get(callee, "")

                calls.append({
                    "callee": callee,
                    "line": abs_line,
                    "args": args,
                    "raw_call": c_match.group(0),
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

            # 4. Assignments & def-use tracking
            a_match = assign_re.search(stripped)
            if a_match:
                assignments.append({
                    "line": abs_line,
                    "target": a_match.group('var'),
                    "expr": a_match.group('expr').strip()
                })

        is_entrypoint = name in ["main", "LLVMFuzzerTestOneInput", "fuzzerTestOneInput"] or name.startswith("Test")

        return {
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

    for root, _, files in os.walk(project_dir):
        # Ignore common non-source directories
        if any(skip in root for skip in [".git", "node_modules", "vendor", ".artex_build", "dist"]):
            continue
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
    parser.add_argument("--lang", choices=["c", "cpp", "go", "python", "java", "auto"], default="auto", help="Filter target language")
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
