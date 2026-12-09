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

def hex_to_byte_strings(hex_str: str) -> list:
    """Converts a hex number into both big-endian and little-endian escaped byte strings."""
    if len(hex_str) % 2 != 0:
        hex_str = '0' + hex_str
    try:
        be_vals = bytes.fromhex(hex_str)
        le_vals = be_vals[::-1]
        out = [f'"{"".join(f"\\\\x{b:02x}" for b in be_vals)}"']
        if le_vals != be_vals:
            out.append(f'"{"".join(f"\\\\x{b:02x}" for b in le_vals)}"')
        return out
    except Exception:
        return []

def extract_tokens_from_file(file_path: str) -> tuple:
    """Extracts comparison strings, general strings, and hex magics from a file."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception:
        return set(), set(), set()

    # Strip comments (supports C/C++/Go/Rust/Java + Python #)
    if str(file_path).endswith(".py"):
        content = re.sub(r'#.*', '', content)
    else:
        content = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)
        content = re.sub(r'//.*', '', content)

    cmp_tokens = set()
    for m in CMP_STRING_REGEX.finditer(content):
        tok = m.group("token")
        if len(tok) >= 2 and not tok.startswith("%"):
            cmp_tokens.add(tok)

    general_tokens = set()
    for m in GENERAL_STRING_REGEX.finditer(content):
        tok = m.group("token")
        if 2 <= len(tok) <= 64:
            if not re.match(r'^%[0-9]*[a-zA-Z]$', tok) and not tok.isspace():
                general_tokens.add(tok)

    hex_magics = set()
    for m in HEX_MAGIC_REGEX.finditer(content):
        h = m.group("hex")
        if 4 <= len(h) <= 16:
            for idx_e, byte_repr in enumerate(hex_to_byte_strings(h)):
                endian = "be" if idx_e == 0 else "le"
                hex_magics.add((f"{h}_{endian}", byte_repr))

    return cmp_tokens, general_tokens, hex_magics


def extract_tokens_from_binary(bin_path: str) -> set:
    """Scan ELF/PE .rodata/.data sections via elftools/pefile (with printable strings fallback)."""
    tokens = set()
    try:
        raw = Path(bin_path).read_bytes()
    except Exception:
        return tokens
    sections = []
    if raw[:4] == b"\x7fELF":
        try:
            from elftools.elf.elffile import ELFFile
            import io
            elf = ELFFile(io.BytesIO(raw))
            for sec in elf.iter_sections():
                if sec.name in (".rodata", ".data", ".rodata.str1.1", "__cstring"):
                    sections.append(sec.data())
        except Exception:
            pass
    elif raw[:2] == b"MZ":
        parsed_pe = False
        try:
            import pefile
            pe = pefile.PE(data=raw)
            for sec in pe.sections:
                sname = sec.Name.decode("ascii", "ignore").strip("\x00")
                if any(k in sname for k in (".rdata", ".data")):
                    sections.append(sec.get_data())
            parsed_pe = len(sections) > 0
        except Exception:
            pass
        if not parsed_pe and len(raw) >= 0x40:
            try:
                import struct
                pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
                if pe_off + 24 < len(raw) and raw[pe_off:pe_off + 4] == b"PE\x00\x00":
                    _, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
                    sec_off = pe_off + 24 + opt_sz
                    for idx_s in range(nsec):
                        sh = sec_off + idx_s * 40
                        if sh + 40 > len(raw):
                            break
                        sname = raw[sh:sh + 8].decode("ascii", "ignore").strip("\x00")
                        _, _, rsz, rptr = struct.unpack_from("<IIII", raw, sh + 8)
                        if any(k in sname for k in (".rdata", ".data")) and rptr + rsz <= len(raw):
                            sections.append(raw[rptr:rptr + rsz])
            except Exception:
                pass
    if not sections:
        sections = [raw[:1024 * 1024]]
    for sec in sections:
        for m in re.finditer(rb"[ -~]{4,48}", sec):
            s = m.group(0).decode("ascii", "ignore").strip()
            if s and not s.isspace():
                tokens.add(s)
    return tokens


def extract_project_dictionary(project_dir: str, out_dict_path: str, max_general: int = 1000) -> dict:
    """Recursively scans multi-language sources and ELF/PE binaries and emits .dict file."""
    p = Path(project_dir).resolve()

    all_cmp = set()
    all_general = set()
    all_hex = set()

    for ext in ["*.c", "*.cpp", "*.cc", "*.h", "*.hpp", "*.go", "*.rs", "*.java", "*.py"]:
        for sf in p.rglob(ext):
            cmps, gens, hexes = extract_tokens_from_file(str(sf))
            all_cmp.update(cmps)
            all_general.update(gens)
            all_hex.update(hexes)

    # Scan compiled ELF/PE binaries in project_dir if present
    for bf in p.rglob("*"):
        if bf.is_file() and (bf.suffix in ("", ".so", ".dll", ".exe", ".bin") or "fuzz" in bf.name):
            try:
                head = bf.read_bytes()[:4]
                if head == b"\x7fELF" or head[:2] == b"MZ":
                    all_general.update(extract_tokens_from_binary(str(bf)))
            except Exception:
                pass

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

    # 3. General tokens (configurable cap, default 1000, 0=unlimited)
    dict_lines.append("\n# --- General String & Binary Literals ---")
    pool = sorted(list(all_general - all_cmp))
    gen_list = pool if max_general <= 0 else pool[:max_general]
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
    parser.add_argument("--max-general", type=int, default=1000, help="Cap general tokens (0=unlimited)")

    args = parser.parse_args()
    res = extract_project_dictionary(args.project_dir, args.out_dict, max_general=args.max_general)
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
