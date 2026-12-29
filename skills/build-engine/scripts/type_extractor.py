#!/usr/bin/env python3
"""
type_extractor.py - C/C++ Header AST Parser & API Signature Extractor
Extracts exported function prototypes, parameter types, semantic roles,
lifecycle pairs (init/free), and calculates fuzzability scores.
"""

import os
import sys
import re
import json
import argparse
from pathlib import Path

_SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv"}

# Regex patterns to parse C/C++ function declarations and inline definitions
FUNC_DECL_REGEX = re.compile(
    r'(?P<return_type>(?:(?:extern\s+|static\s+|inline\s+|__inline__\s+|const\s+|unsigned\s+|signed\s+|struct\s+|enum\s+)*[a-zA-Z_][a-zA-Z0-9_]*\s*(?:\*+\s*|\s+)))\s*'
    r'(?P<func_name>[a-zA-Z_][a-zA-Z0-9_]*)\s*'
    r'\((?P<args>[^)]*)\)\s*(?:;|(?=\{))',
    re.MULTILINE
)

# Semantic parameter classifiers
BUFFER_DATA_TYPES = [
    "uint8_t*", "const uint8_t*", "unsigned char*", "const unsigned char*",
    "char*", "const char*", "void*", "const void*"
]

LENGTH_NAMES = ["len", "length", "size", "bytes", "buflen", "count", "nbytes", "sz"]
LENGTH_TYPES = ["size_t", "int", "uint32_t", "unsigned int", "ssize_t", "long", "uint64_t"]

INIT_PATTERNS = ["init", "create", "new", "alloc", "open", "parse", "load", "start"]
CLEANUP_PATTERNS = ["free", "destroy", "close", "cleanup", "release", "delete", "end"]

def clean_type(t: str) -> str:
    """Normalizes type strings by removing excess whitespace and qualifiers."""
    t = re.sub(r'\s+', ' ', t).strip()
    return t

def classify_param(param_type: str, param_name: str) -> str:
    """Classifies parameter into semantic role for fuzz input synthesis."""
    p_type = clean_type(param_type)
    p_name = param_name.lower().strip()

    # Check for buffer size / length
    if any(p_name == l or p_name.endswith("_" + l) or p_name.startswith(l + "_") for l in LENGTH_NAMES):
        if any(lt in p_type for lt in LENGTH_TYPES):
            return "BUFFER_SIZE"

    # Check for raw byte buffer data / double pointers / arrays
    ptr_depth = p_type.count("*") + (1 if "[" in p_type else 0)
    if ptr_depth >= 2:
        return "OUTPUT_POINTER"

    is_ptr = ptr_depth == 1
    base_no_ptr = p_type.replace("*", "").replace("const", "").replace("[]", "").strip()

    if is_ptr:
        if base_no_ptr in ["uint8_t", "unsigned char", "void"]:
            return "BUFFER_DATA"
        if base_no_ptr in ["char"]:
            # If name hints at buffer or payload
            if any(h in p_name for h in ["buf", "data", "bytes", "payload", "stream", "packet", "chunk"]):
                return "BUFFER_DATA"
            return "STRING_PARAM"
        if base_no_ptr in [
            "int", "unsigned int", "long", "unsigned long", "short", "unsigned short",
            "uint32_t", "int32_t", "uint16_t", "int16_t", "uint64_t", "int64_t",
            "size_t", "ssize_t", "float", "double", "bool",
        ]:
            return "SCALAR_POINTER"
        # Pointer to struct / typedef
        return "CONTEXT_HANDLE"

    # Primitive scalars
    if p_type in ["int", "uint32_t", "uint16_t", "uint8_t", "int32_t", "long", "short", "float", "double", "bool"]:
        return "SCALAR_NUMERIC"

    return "GENERIC_VALUE"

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

def parse_parameters(args_str: str) -> list:
    """Parses parameter list string into structured parameter objects respecting nested <> and ()."""
    args_str = args_str.strip()
    if not args_str or args_str == "void":
        return []

    params = []
    raw_parts = _split_top_level_params(args_str)

    for part in raw_parts:
        if part == "...":
            params.append({
                "type": "...",
                "name": "varargs",
                "role": "VARARGS"
            })
            continue

        tokens = part.split()
        if not tokens:
            continue

        # Last token is typically parameter name if it's an identifier without *
        last_tok = tokens[-1]
        name = ""
        type_parts = tokens[:]
        array_suffix = ""
        if "[" in last_tok and "]" in last_tok:
            base_part, brk = last_tok.split("[", 1)
            last_tok = base_part
            array_suffix = " *"

        if "*" in last_tok:
            # Pointer stars attached to name: e.g. "char *name", "uint8_t **out"
            stars = last_tok.count("*")
            clean_name = last_tok.replace("*", "").strip()
            if clean_name:
                name = clean_name
                type_parts[-1] = "*" * stars
            else:
                name = f"arg_{len(params)}"
        else:
            if len(tokens) > 1 and not last_tok.startswith("*"):
                name = last_tok or f"arg_{len(params)}"
                type_parts = tokens[:-1]
            else:
                name = f"arg_{len(params)}"

        param_type = clean_type(" ".join(type_parts)) + array_suffix
        # Preserve multi-star pointer groupings (e.g. uint8_t **, char *const *)
        param_type = re.sub(r'\s*(\*+)', lambda m: " " + m.group(1), param_type)
        param_type = clean_type(param_type)

        role = classify_param(param_type, name)

        params.append({
            "name": name,
            "type": param_type,
            "role": role,
            "raw_declaration": part
        })

    return params

def calculate_fuzzability(func_info: dict) -> int:
    """Scores fuzzability from 0 to 100 based on argument suitability."""
    params = func_info["parameters"]
    if not params:
        return 5 # Void function

    score = 40
    has_buffer = False
    has_size = False
    has_string = False
    has_handle = False

    for p in params:
        role = p["role"]
        if role == "BUFFER_DATA":
            has_buffer = True
            score += 30
        elif role == "BUFFER_SIZE":
            has_size = True
            score += 20
        elif role == "STRING_PARAM":
            has_string = True
            score += 25
        elif role == "CONTEXT_HANDLE":
            has_handle = True

    if has_buffer and has_size:
        score += 20
    elif has_buffer and not has_size:
        score += 5

    fname = func_info["name"].lower()
    if any(p in fname for p in ["parse", "decode", "unpack", "read", "load", "from_", "deserialize"]):
        score += 15
    if any(p in fname for p in ["get_", "is_", "set_"]):
        score -= 20

    return max(0, min(100, score))

def _strip_lifecycle_verb(name_low: str, verbs: list) -> str:
    verb_pat = "|".join(verbs)
    out = re.sub(rf'^(?:{verb_pat})(?:_|$)', '', name_low)
    out = re.sub(rf'(?:^|_)(?:{verb_pat})$', '', out)
    return out.strip("_")


def find_lifecycle_pairs(functions: list) -> list:
    """Finds associated constructor / destructor lifecycle pairs (prefix or suffix forms)."""
    cleanups = {}
    inits = {}

    for f in functions:
        fname = f["name"].lower()
        if any(re.search(rf'(?:^|_){c}(?:_|$)', fname) for c in CLEANUP_PATTERNS):
            cleanups[f["name"]] = f
        if any(re.search(rf'(?:^|_){i}(?:_|$)', fname) for i in INIT_PATTERNS):
            inits[f["name"]] = f

    pairs = []
    # Match by common token / prefix regardless of init_ctx vs ctx_init ordering
    for ifname, _ifunc in inits.items():
        base = _strip_lifecycle_verb(ifname.lower(), INIT_PATTERNS)
        for cfname, _cfunc in cleanups.items():
            cbase = _strip_lifecycle_verb(cfname.lower(), CLEANUP_PATTERNS)
            if base == cbase and base:
                pairs.append({
                    "init_func": ifname,
                    "free_func": cfname,
                    "cleanup_func": cfname,
                    "prefix": base
                })

    return pairs

def extract_signatures_from_header(header_path: str) -> list:
    """Extracts function prototypes from a single header file."""
    if not os.path.exists(header_path):
        return []

    with open(header_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    # Strip comments to prevent false matches inside comments
    content = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)
    content = re.sub(r'//.*', '', content)

    functions = []
    seen_names = set()

    for match in FUNC_DECL_REGEX.finditer(content):
        ret_type = clean_type(match.group("return_type"))
        name = match.group("func_name").strip()
        args_str = match.group("args").strip()

        # Filter out typedefs or control statements mistakenly captured
        if name in seen_names or ret_type.startswith("typedef") or name in ["if", "while", "for", "switch"]:
            continue

        seen_names.add(name)
        params = parse_parameters(args_str)

        func_info = {
            "name": name,
            "return_type": ret_type,
            "parameters": params,
            "header_file": os.path.abspath(header_path),
            "header_basename": os.path.basename(header_path)
        }
        func_info["fuzzability_score"] = calculate_fuzzability(func_info)
        functions.append(func_info)

    return functions

def main():
    parser = argparse.ArgumentParser(description="Autonomous C/C++ Header AST Parser & API Signature Extractor")
    parser.add_argument("--headers", nargs="+", default=[], help="Specific header files to inspect")
    parser.add_argument("--project-dir", help="Project directory to scan headers from")
    parser.add_argument("--out-json", help="Path to write extracted signatures JSON")
    parser.add_argument("--min-score", type=int, default=30, help="Minimum fuzzability score filter")

    args = parser.parse_args()

    header_files = []
    if args.headers:
        header_files.extend(args.headers)
    elif args.project_dir:
        p = Path(args.project_dir).resolve()
        for ext in ["*.h", "*.hpp", "*.hxx"]:
            for h in p.rglob(ext):
                if any(part in _SKIP_DIRS or part.startswith(".artex_") for part in h.parts):
                    continue
                header_files.append(str(h))

    all_functions = []
    for hf in header_files:
        funcs = extract_signatures_from_header(hf)
        all_functions.extend(funcs)

    # Sort functions by fuzzability score descending
    all_functions.sort(key=lambda x: x["fuzzability_score"], reverse=True)

    lifecycle_pairs = find_lifecycle_pairs(all_functions)

    filtered_candidates = [f for f in all_functions if f["fuzzability_score"] >= args.min_score]

    result = {
        "status": "success",
        "total_functions_found": len(all_functions),
        "fuzzable_candidates_count": len(filtered_candidates),
        "lifecycle_pairs_count": len(lifecycle_pairs),
        "lifecycle_pairs": lifecycle_pairs,
        "fuzzable_candidates": filtered_candidates
    }

    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
