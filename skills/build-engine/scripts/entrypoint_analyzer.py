#!/usr/bin/env python3
"""
entrypoint_analyzer.py - Target Function Entrypoint & Dependency Analyzer
Inspects target library headers, compilation databases, and AST signatures to discover
public API entrypoints, header dependency trees, parameter roles, lifecycle pairs
(init/create -> target_call -> destroy/free), and compiler flags (-I, -D, objects).
"""

import os
import sys
import re
import json
import shlex
import argparse
from pathlib import Path

_SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv"}

# Function declaration pattern in headers
FUNC_DECL_PATTERN = re.compile(
    r'(?P<ret>(?:(?:extern\s+|static\s+|inline\s+|virtual\s+|const\s+|unsigned\s+|signed\s+|struct\s+|enum\s+)*'
    r'[a-zA-Z_][a-zA-Z0-9_:<>\s]*\s*(?:\*+\s*|\s+)))\s*'
    r'(?P<name>[a-zA-Z_][a-zA-Z0-9_:]*)\s*'
    r'\((?P<params>[^)]*)\)\s*'
    r'(?P<qualifiers>(?:const|override|noexcept|\s+)*)\s*(?:;|(?=\{))',
    re.MULTILINE
)


def _strip_comments(text: str) -> str:
    def _repl(m):
        s = m.group(0)
        return "\n" * s.count("\n") if s.startswith("/") else s
    return re.sub(
        r'//.*?$|/\*.*?\*/|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"',
        _repl,
        text,
        flags=re.DOTALL | re.MULTILINE,
    )


def _split_top_level_params(args_str: str) -> list:
    parts, cur, depth_p, depth_t, depth_b = [], [], 0, 0, 0
    for ch in args_str:
        if ch == '(':
            depth_p += 1
        elif ch == ')':
            depth_p = max(0, depth_p - 1)
        elif ch == '<':
            depth_t += 1
        elif ch == '>':
            depth_t = max(0, depth_t - 1)
        elif ch == '[':
            depth_b += 1
        elif ch == ']':
            depth_b = max(0, depth_b - 1)
        elif ch == ',' and depth_p == 0 and depth_t == 0 and depth_b == 0:
            tok = "".join(cur).strip()
            if tok:
                parts.append(tok)
            cur = []
            continue
        cur.append(ch)
    if cur:
        tok = "".join(cur).strip()
        if tok:
            parts.append(tok)
    return parts


def _split_cmd_tokens(cmd: str) -> list:
    if not cmd:
        return []
    tokens = shlex.split(cmd, posix=(os.name != "nt"))
    if os.name == "nt":
        out = []
        for t in tokens:
            if len(t) >= 2 and ((t[0] == '"' and t[-1] == '"') or (t[0] == "'" and t[-1] == "'")):
                t = t[1:-1]
            out.append(t)
        return out
    return tokens


_SIZE_WORD_RE = re.compile(r'(?:^|_)(?:len|size|sz|count|cnt|bytes|length|capacity|buflen|nbytes)(?:$|_)|(?:len|size|count|bytes|length|capacity)$')


def _is_size_param_name(p_name_lower: str) -> bool:
    if p_name_lower in ("n", "sz", "len", "size", "cnt", "count", "length", "bytes", "capacity", "buflen", "nbytes"):
        return True
    if p_name_lower.startswith("n_") or p_name_lower.endswith("_n"):
        return True
    return bool(_SIZE_WORD_RE.search(p_name_lower))


def classify_parameter(p_name: str, p_type: str, all_param_names: list) -> str:
    """Classifies parameter into functional role for fuzzer harness generation."""
    p_name_lower = p_name.lower()
    p_type_lower = p_type.lower()

    # Size parameter detection (word-boundary / suffix safe; never match bare 'n' inside 'filename'/'token'/'json')
    if ("*" not in p_type_lower and "&" not in p_type_lower) and (
        _is_size_param_name(p_name_lower) or any(t in p_type_lower for t in ["size_t", "ssize_t"])
    ):
        return "BUFFER_SIZE"

    # Raw buffer data detection
    if any(ptr in p_type_lower for ptr in ["uint8_t *", "char *", "void *", "unsigned char *", "byte *"]):
        if any(h in p_name_lower for h in ["str", "string", "name", "path", "url", "text", "cmd", "query", "token", "host", "msg"]) and not any(_is_size_param_name(n) for n in all_param_names):
            return "STRING_PARAM"
        return "BUFFER_DATA"

    # Struct / Context object pointer
    if "*" in p_type or "&" in p_type:
        if "char" not in p_type_lower and "void" not in p_type_lower and "uint8" not in p_type_lower:
            return "STRUCT_POINTER"
        return "BUFFER_DATA"

    # Scalar numeric / flag
    if any(t in p_type_lower for t in ["int", "long", "short", "float", "double", "bool", "uint"]):
        return "SCALAR_NUMERIC"

    return "UNKNOWN"

class EntrypointAnalyzer:
    """
    Analyzes target library entrypoints, headers, and build manifests.
    """

    def __init__(self, project_dir: str, func_name: str, header: str = None, comp_db_path: str = None):
        self.project_dir = os.path.abspath(project_dir)
        self.func_name = func_name
        self.header = os.path.abspath(header) if header and os.path.exists(header) else None
        self.comp_db_path = os.path.abspath(comp_db_path) if comp_db_path and os.path.exists(comp_db_path) else None
        self.comp_db = []
        if self.comp_db_path:
            try:
                with open(self.comp_db_path, "r", encoding="utf-8") as f:
                    self.comp_db = json.load(f)
            except Exception:
                self.comp_db = []

    def analyze(self) -> dict:
        # 1. Discover header if not provided
        if not self.header:
            self.header = self._find_header_for_func(self.func_name)

        func_info = None
        if self.header and os.path.exists(self.header):
            func_info = self._parse_header_for_func(self.header, self.func_name)

        if not func_info:
            # Search all project sources/headers
            func_info = self._search_project_for_func(self.func_name)

        if not func_info:
            # Fallback default signature (buffer + size)
            func_info = {
                "name": self.func_name,
                "return_type": "int",
                "parameters": [
                    {"name": "data", "type": "const uint8_t *", "role": "BUFFER_DATA", "is_pointer": True},
                    {"name": "size", "type": "size_t", "role": "BUFFER_SIZE", "is_pointer": False}
                ],
                "header": self.header or "",
                "is_cpp": False
            }

        # 2. Lifecycle analysis (init / free pairing for struct pointers)
        lifecycle = self._discover_lifecycle(func_info)

        # 3. Extract build flags, include paths, definitions from compilation DB
        build_flags = self._extract_build_flags()

        return {
            "status": "success",
            "project_dir": self.project_dir,
            "func_name": self.func_name,
            "header": func_info.get("header", ""),
            "return_type": func_info.get("return_type", "void"),
            "parameters": func_info.get("parameters", []),
            "lifecycle": lifecycle,
            "include_dirs": build_flags.get("include_dirs", []),
            "definitions": build_flags.get("definitions", []),
            "object_files": build_flags.get("object_files", []),
            "is_cpp": func_info.get("is_cpp", False) or build_flags.get("is_cpp", False)
        }

    def _find_header_for_func(self, func_name: str) -> str:
        """Searches project headers for declaration of func_name."""
        header_candidates = []
        for root, dirnames, files in os.walk(self.project_dir):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".artex_")]
            for file in files:
                if file.endswith((".h", ".hpp", ".hxx", ".hh")):
                    header_candidates.append(os.path.join(root, file))

        # Prioritize headers under include/ or inc/
        header_candidates.sort(key=lambda p: (0 if any(d in p for d in ["include", "inc"]) else 1, len(p)))

        for h_path in header_candidates:
            try:
                with open(h_path, "r", encoding="utf-8", errors="replace") as f:
                    content = _strip_comments(f.read())
                    if re.search(r'\b' + re.escape(func_name) + r'\b', content):
                        return h_path
            except Exception:
                continue
        return ""

    def _parse_header_for_func(self, header_path: str, func_name: str) -> dict:
        """Parses target header to extract function signature."""
        try:
            with open(header_path, "r", encoding="utf-8", errors="replace") as f:
                raw_content = f.read()
        except Exception:
            return None

        content = _strip_comments(raw_content)
        is_cpp = header_path.endswith((".hpp", ".hxx", ".hh")) or bool(re.search(r'\b(?:namespace|class|template)\b', content))

        for match in FUNC_DECL_PATTERN.finditer(content):
            name = match.group('name').strip()
            if name == func_name:
                ret_type = match.group('ret').strip()
                params_str = match.group('params').strip()
                params = self._parse_parameters(params_str)
                return {
                    "name": name,
                    "return_type": ret_type,
                    "parameters": params,
                    "header": header_path,
                    "is_cpp": is_cpp
                }
        return None

    def _search_project_for_func(self, func_name: str) -> dict:
        """Searches all project files for function definition."""
        for root, dirnames, files in os.walk(self.project_dir):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".artex_")]
            for file in files:
                if file.endswith((".c", ".cpp", ".cc", ".cxx", ".h", ".hpp")):
                    file_path = os.path.join(root, file)
                    res = self._parse_header_for_func(file_path, func_name)
                    if res:
                        return res
        return None

    def _parse_parameters(self, params_str: str) -> list:
        if not params_str or params_str == "void":
            return []
        param_parts = _split_top_level_params(params_str)
        names_list = []
        parsed_raw = []

        for part in param_parts:
            if part == "...":
                continue
            tokens = part.split()
            if not tokens:
                continue
            last_tok = tokens[-1]
            p_name = last_tok.replace('*', '').replace('&', '').split('[', 1)[0].strip()
            p_type = " ".join(tokens[:-1]) if len(tokens) > 1 else tokens[0]
            ptr_count = last_tok.count('*')
            if ptr_count:
                p_type += " " + ("*" * ptr_count)
            elif '&' in last_tok:
                p_type += " &"
            if '[' in last_tok:
                p_type += " *"
            if not p_name or p_name == p_type.strip():
                p_name = f"arg_{len(parsed_raw)}"
            names_list.append(p_name.lower())
            parsed_raw.append((p_name, p_type))

        final_params = []
        for p_name, p_type in parsed_raw:
            role = classify_parameter(p_name, p_type, names_list)
            is_ptr = '*' in p_type or '&' in p_type
            final_params.append({
                "name": p_name,
                "type": p_type.strip(),
                "role": role,
                "is_pointer": is_ptr
            })
        return final_params

    def _discover_lifecycle(self, func_info: dict) -> dict:
        """Finds initialization and teardown pairs for struct pointers."""
        lifecycle = {
            "has_lifecycle": False,
            "struct_type": "",
            "init_func": "",
            "free_func": "",
            "cleanup_func": "",
            "init_call": "",
            "free_call": ""
        }

        struct_params = [p for p in func_info.get("parameters", []) if p["role"] == "STRUCT_POINTER"]
        if not struct_params:
            return lifecycle

        target_struct = struct_params[0]["type"].replace('*', '').replace('&', '').strip()
        type_token = target_struct.split()[-1] if target_struct else ""
        if not type_token:
            return lifecycle

        # Look in header and project for init and free functions
        search_dirs = [os.path.dirname(self.header)] if self.header else [self.project_dir]
        init_candidates = []
        free_candidates = []

        init_keywords = ["init", "create", "new", "open", "alloc"]
        free_keywords = ["free", "destroy", "close", "cleanup", "delete", "release"]

        for s_dir in search_dirs:
            if not os.path.exists(s_dir):
                continue
            for root, dirnames, files in os.walk(s_dir):
                dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".artex_")]
                for f in files:
                    if f.endswith((".h", ".hpp", ".c")):
                        f_path = os.path.join(root, f)
                        try:
                            with open(f_path, "r", encoding="utf-8", errors="replace") as hf:
                                content = _strip_comments(hf.read())
                                for match in FUNC_DECL_PATTERN.finditer(content):
                                    fname = match.group('name').strip().lower()
                                    raw_fname = match.group('name').strip()
                                    if type_token.lower() in fname:
                                        sig_info = {
                                            "name": raw_fname,
                                            "ret": match.group('ret').strip(),
                                            "params": self._parse_parameters(match.group('params').strip()),
                                        }
                                        if any(k in fname for k in init_keywords):
                                            init_candidates.append(sig_info)
                                        elif any(k in fname for k in free_keywords):
                                            free_candidates.append(sig_info)
                        except Exception:
                            continue

        if init_candidates:
            ic = init_candidates[0]
            lifecycle["has_lifecycle"] = True
            lifecycle["struct_type"] = target_struct
            lifecycle["init_func"] = ic["name"]
            if len(ic["params"]) == 0:
                lifecycle["init_call"] = f"{ic['name']}()"
            elif any(p["role"] in ("BUFFER_DATA", "BUFFER_SIZE") for p in ic["params"]):
                arg_exprs = ["(const uint8_t *)Data" if p["role"] == "BUFFER_DATA" else ("Size" if p["role"] == "BUFFER_SIZE" else "0") for p in ic["params"]]
                lifecycle["init_call"] = f"{ic['name']}({', '.join(arg_exprs)})"
            else:
                lifecycle["init_call"] = f"{ic['name']}(" + ", ".join("NULL" if p["is_pointer"] else "0" for p in ic["params"]) + ")"
        if free_candidates:
            fc = free_candidates[0]
            lifecycle["free_func"] = fc["name"]
            lifecycle["cleanup_func"] = fc["name"]
            if len(fc["params"]) == 1 and "**" in fc["params"][0].get("type", ""):
                lifecycle["free_call"] = f"{fc['name']}(&ctx)"
            elif len(fc["params"]) >= 1:
                lifecycle["free_call"] = f"{fc['name']}(ctx)"
            else:
                lifecycle["free_call"] = f"{fc['name']}()"

        return lifecycle

    def _extract_build_flags(self) -> dict:
        """Extracts include search paths, defines, and object files from compile commands."""
        include_dirs = set()
        definitions = set()
        object_files = set()
        is_cpp = False

        # Add project dir and common include dirs
        include_dirs.add(self.project_dir)
        for cand in ["include", "inc", "src", "lib"]:
            cand_path = os.path.join(self.project_dir, cand)
            if os.path.exists(cand_path):
                include_dirs.add(cand_path)

        for entry in self.comp_db:
            cmd = entry.get("command", "")
            cmd_args = entry.get("arguments", [])
            tokens = cmd_args if cmd_args else _split_cmd_tokens(cmd)
            if not tokens:
                continue

            if any(cpp in tokens[0] for cpp in ["clang++", "g++", "c++"]):
                is_cpp = True

            for idx, tok in enumerate(tokens):
                if tok.startswith("-I"):
                    inc_path = tok[2:].strip()
                    if not inc_path and idx + 1 < len(tokens):
                        inc_path = tokens[idx + 1]
                    if inc_path:
                        abs_inc = os.path.abspath(os.path.join(entry.get("directory", self.project_dir), inc_path))
                        if os.path.exists(abs_inc):
                            include_dirs.add(abs_inc)
                elif tok.startswith("-D"):
                    definitions.add(tok)
                elif tok.endswith((".o", ".obj", ".a")):
                    abs_obj = os.path.abspath(os.path.join(entry.get("directory", self.project_dir), tok))
                    if os.path.exists(abs_obj):
                        object_files.add(abs_obj)

        return {
            "include_dirs": sorted(list(include_dirs)),
            "definitions": sorted(list(definitions)),
            "object_files": sorted(list(object_files)),
            "is_cpp": is_cpp
        }

def main():
    parser = argparse.ArgumentParser(description="Target Function Entrypoint & Dependency Analyzer")
    parser.add_argument("--project-dir", required=True, help="Target project root directory")
    parser.add_argument("--func-name", required=True, help="Target function name")
    parser.add_argument("--header", help="Optional explicit header path")
    parser.add_argument("--compile-commands", help="Optional path to compile_commands.json")
    parser.add_argument("--out-json", help="Optional path to save JSON output")

    args = parser.parse_args()

    analyzer = EntrypointAnalyzer(
        project_dir=args.project_dir,
        func_name=args.func_name,
        header=args.header,
        comp_db_path=args.compile_commands
    )
    result = analyzer.analyze()

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
