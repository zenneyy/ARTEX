#!/usr/bin/env python3
"""
dictionary_extractor.py - Automated Token & Magic Byte Dictionary Extractor
Scans source files, ASTs, and headers to extract string literals, comparisons,
and magic constants into a standard libFuzzer / AFL .dict file.
"""

import os
import sys
import re
import json
import argparse
from pathlib import Path

# Match string literals inside strcmp, strncmp, memcmp, etc.
CMP_STRING_REGEX = re.compile(
    r'\b(?:strcmp|strncmp|strcasecmp|strncasecmp|memcmp)\s*\(\s*[^,]+,\s*"(?P<token>(?:\\.|[^\\"])+)"',
    re.MULTILINE
)

# Match general string literals in C code
GENERAL_STRING_REGEX = re.compile(
    r'"(?P<token>(?:\\.|[^\\"]){2,64})"',
    re.MULTILINE
)

# Match hex magic numbers (e.g. 0x89504e47 or 0x504b0304)
HEX_MAGIC_REGEX = re.compile(
    r'\b0x(?P<hex>[0-9a-fA-F]{4,16})\b'
)

def clean_token_for_dict(token: str) -> str:
    """Escapes token properly for AFL/libFuzzer dictionary format."""
    # Escape quotes and backslashes
    escaped = token.replace('\\', '\\\\').replace('"', '\\"')
    return f'"{escaped}"'

def hex_to_byte_string(hex_str: str) -> str:
    """Converts a hex number into escaped byte string."""
    if len(hex_str) % 2 != 0:
        hex_str = '0' + hex_str
    try:
        byte_vals = bytes.fromhex(hex_str)
        # libFuzzer dict format: "\x89\x50\x4e\x47"
        res = "".join([f"\\x{b:02x}" for b in byte_vals])
        return f'"{res}"'
    except Exception:
        return ""

def extract_tokens_from_file(file_path: str) -> tuple:
    """Extracts comparison strings, general strings, and hex magics from a file."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception:
        return set(), set(), set()

    # Strip comments
    content = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)
    content = re.sub(r'//.*', '', content)

    cmp_tokens = set()
    for m in CMP_STRING_REGEX.finditer(content):
        tok = m.group("token")
        if len(tok) >= 2 and not tok.startswith("%"): # Ignore pure format strings here
            cmp_tokens.add(tok)

    general_tokens = set()
    for m in GENERAL_STRING_REGEX.finditer(content):
        tok = m.group("token")
        if len(tok) >= 3 and len(tok) <= 32:
            # Filter out common C format strings or simple spacing
            if not re.match(r'^%[0-9]*[a-zA-Z]$', tok) and not tok.isspace():
                general_tokens.add(tok)

    hex_magics = set()
    for m in HEX_MAGIC_REGEX.finditer(content):
        h = m.group("hex")
        if len(h) >= 4 and len(h) <= 16:
            byte_repr = hex_to_byte_string(h)
            if byte_repr:
                hex_magics.add((h, byte_repr))

    return cmp_tokens, general_tokens, hex_magics

def extract_project_dictionary(project_dir: str, out_dict_path: str) -> dict:
    """Recursively scans project and emits .dict file."""
    p = Path(project_dir).resolve()
    
    all_cmp = set()
    all_general = set()
    all_hex = set()

    for ext in ["*.c", "*.cpp", "*.cc", "*.h", "*.hpp"]:
        for sf in p.rglob(ext):
            cmps, gens, hexes = extract_tokens_from_file(str(sf))
            all_cmp.update(cmps)
            all_general.update(gens)
            all_hex.update(hexes)

    dict_lines = [
        "# ARTEX Autonomous Fuzzing Dictionary",
        f"# Generated from: {project_dir}",
        ""
    ]

    idx = 1
    # 1. High-priority comparison tokens
    dict_lines.append("# --- High-Priority Comparison Tokens ---")
    for tok in sorted(list(all_cmp)):
        dict_lines.append(f'token_cmp_{idx}={clean_token_for_dict(tok)}')
        idx += 1

    # 2. Hex magic constants
    dict_lines.append("\n# --- Magic Byte Constants ---")
    for h, byte_repr in sorted(list(all_hex)):
        dict_lines.append(f'magic_{idx}={byte_repr} # 0x{h}')
        idx += 1

    # 3. Selected general tokens (up to 100 to avoid dictionary bloat)
    dict_lines.append("\n# --- General String Literals ---")
    gen_list = sorted(list(all_general - all_cmp))[:100]
    for tok in gen_list:
        dict_lines.append(f'token_str_{idx}={clean_token_for_dict(tok)}')
        idx += 1

    out_p = Path(out_dict_path).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    with open(out_p, "w", encoding="utf-8") as f:
        f.write("\n".join(dict_lines) + "\n")

    return {
        "status": "success",
        "dict_path": str(out_p),
        "comparison_tokens_count": len(all_cmp),
        "magic_constants_count": len(all_hex),
        "general_tokens_count": len(gen_list),
        "total_tokens": len(all_cmp) + len(all_hex) + len(gen_list)
    }

def main():
    parser = argparse.ArgumentParser(description="Automated Fuzzing Dictionary Extractor")
    parser.add_argument("--project-dir", required=True, help="Path to project directory")
    parser.add_argument("--out-dict", default="./fuzz_dict.dict", help="Output path for .dict file")

    args = parser.parse_args()
    res = extract_project_dictionary(args.project_dir, args.out_dict)
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
