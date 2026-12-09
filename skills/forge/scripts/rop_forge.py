#!/usr/bin/env python3
"""
rop_forge.py - ROP Gadget Finder & De Bruijn Cyclic Pattern Solver
Discovers essential ROP gadgets and computes exact stack overwrite offsets.
"""

import sys
import os
import re
import json
import argparse
import struct

def generate_cyclic_pattern(length=1024):
    """Generates a De Bruijn cyclic sequence for exact offset determination."""
    pattern = bytearray()
    for a in range(ord('A'), ord('Z') + 1):
        for b in range(ord('a'), ord('z') + 1):
            for c in range(ord('0'), ord('9') + 1):
                if len(pattern) >= length:
                    return bytes(pattern[:length])
                pattern.extend([a, b, c])
    return bytes(pattern[:length])

def find_cyclic_offset(needle, length=4096):
    """Finds the offset of a 4-byte or 8-byte needle within a cyclic pattern."""
    pattern = generate_cyclic_pattern(length)
    if isinstance(needle, str):
        if needle.startswith("0x") or needle.startswith("0X"):
            # Hex address e.g. 0x61616162 -> reverse endianness for little-endian memory
            try:
                val = int(needle, 16)
                if val > 0xffffffff:
                    needle_bytes = struct.pack("<Q", val)
                else:
                    needle_bytes = struct.pack("<I", val)
            except ValueError:
                return -1
        else:
            needle_bytes = needle.encode("utf-8")
    elif isinstance(needle, bytes):
        needle_bytes = needle
    else:
        return -1

    idx = pattern.find(needle_bytes)
    return idx

def _exec_sections_with_vaddr(binary_path: str, raw_data: bytes):
    """Return list of (vaddr_base, slice_bytes) ONLY covering executable ELF/PE sections."""
    sections = []
    if raw_data[:4] == b"\x7fELF":
        try:
            import io
            from elftools.elf.elffile import ELFFile
            elf = ELFFile(io.BytesIO(raw_data))
            for sec in elf.iter_sections():
                if int(sec.header.get("sh_flags", 0)) & 0x4:  # SHF_EXECINSTR
                    sections.append((int(sec.header.get("sh_addr", 0)), sec.data()))
        except Exception:
            pass
    elif raw_data[:2] == b"MZ":
        parsed = False
        try:
            import pefile
            pe = pefile.PE(data=raw_data)
            img_base = int(pe.OPTIONAL_HEADER.ImageBase)
            for sec in pe.sections:
                if sec.Characteristics & 0x20000000:
                    sections.append((img_base + int(sec.VirtualAddress), sec.get_data()))
            parsed = len(sections) > 0
        except Exception:
            pass
        if not parsed and len(raw_data) >= 0x40:
            try:
                pe_off = struct.unpack_from("<I", raw_data, 0x3C)[0]
                if pe_off + 24 < len(raw_data) and raw_data[pe_off:pe_off + 4] == b"PE\x00\x00":
                    _, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", raw_data, pe_off + 4)
                    opt_off = pe_off + 24
                    magic = struct.unpack_from("<H", raw_data, opt_off)[0] if opt_off + 2 <= len(raw_data) else 0x20B
                    img_base = struct.unpack_from("<I", raw_data, opt_off + 28)[0] if magic == 0x10B else struct.unpack_from("<Q", raw_data, opt_off + 24)[0]
                    sec_off = opt_off + opt_sz
                    for idx_s in range(nsec):
                        sh = sec_off + idx_s * 40
                        if sh + 40 > len(raw_data):
                            break
                        _, rva, rsz, rptr = struct.unpack_from("<IIII", raw_data, sh + 8)
                        ch = struct.unpack_from("<I", raw_data, sh + 36)[0]
                        if ch & 0x20000000 and rptr + rsz <= len(raw_data):
                            sections.append((img_base + rva, raw_data[rptr:rptr + rsz]))
            except Exception:
                pass
    if not sections:
        sections.append((0, raw_data))
    return sections


def scan_rop_gadgets(binary_path, per_category_limit=50):
    """Scans executable ELF/PE sections for semantic ROP/JOP gadgets returning true virtual addresses."""
    if not os.path.isfile(binary_path):
        return []

    try:
        with open(binary_path, "rb") as f:
            data = f.read()
    except Exception:
        return []

    gadgets = []
    patterns = [
        (b"\x5f\xc3", "pop rdi; ret", "ARG1_CONTROL"),
        (b"\x5e\xc3", "pop rsi; ret", "ARG2_CONTROL"),
        (b"\x5a\xc3", "pop rdx; ret", "ARG3_CONTROL"),
        (b"\x59\xc3", "pop rcx; ret", "ARG4_CONTROL"),
        (b"\x58\xc3", "pop rax; ret", "RAX_CONTROL"),
        (b"\x5c\xc3", "pop rsp; ret", "STACK_PIVOT"),
        (b"\xc9\xc3", "leave; ret", "STACK_PIVOT"),
        (b"\x48\x89\x37\xc3", "mov [rdi], rsi; ret", "WRITE_WHAT_WHERE"),
        (b"\x48\x89\x07\xc3", "mov [rdi], rax; ret", "WRITE_WHAT_WHERE"),
        (b"\xff\xe0", "jmp rax", "JOP_DISPATCH"),
        (b"\xff\xe7", "jmp rdi", "JOP_DISPATCH"),
        (b"\x0f\x05\xc3", "syscall; ret", "SYSCALL"),
        (b"\x0f\x05", "syscall", "SYSCALL"),
        (b"\xcd\x80", "int 0x80", "INT80"),
        (b"\xc3", "ret", "ALIGNMENT_RET"),
        # ARM64 / ARM32 / MIPS / x86-32 cross-arch gadgets
        (b"\xc0\x03\x5f\xd6", "ret (arm64)", "ALIGNMENT_RET"),
        (b"\x01\x00\x00\xd4", "svc #0 (arm64)", "SYSCALL"),
        (b"\x1e\xff\x2f\xe1", "bx lr (arm32)", "ALIGNMENT_RET"),
        (b"\x00\x00\x00\xef", "svc #0 (arm32)", "SYSCALL"),
        (b"\x01\x80\xbd\xe8", "pop {r0, pc} (arm32)", "ARG1_CONTROL"),
        (b"\x08\x00\xe0\x03", "jr $ra (mips)", "ALIGNMENT_RET"),
        (b"\x0c\x00\x00\x00", "syscall (mips)", "SYSCALL"),
        (b"\x5b\xc3", "pop ebx; ret (x86-32)", "ARG1_CONTROL"),
        (b"\x5d\xc3", "pop ebp; ret (x86-32)", "STACK_PIVOT"),
        (b"\x83\xc4\x08\xc3", "add esp, 8; ret (x86-32)", "STACK_PIVOT"),
    ]

    exec_sections = _exec_sections_with_vaddr(binary_path, data)
    # Prefer Capstone disassembly-based multi-arch gadget classification when installed
    cs_gadgets = _scan_with_capstone(exec_sections, data, per_category_limit)
    if cs_gadgets:
        return cs_gadgets

    for pat, desc, cap in patterns:
        cat_count = 0
        for vaddr_base, sec_bytes in exec_sections:
            for m in re.finditer(re.escape(pat), sec_bytes):
                vaddr = vaddr_base + m.start()
                gadgets.append({
                    "vaddr": f"0x{vaddr:x}",
                    "offset": f"0x{vaddr:x}",
                    "description": desc,
                    "capability": cap,
                    "bytes": pat.hex()
                })
                cat_count += 1
                if per_category_limit > 0 and cat_count >= per_category_limit:
                    break
            if per_category_limit > 0 and cat_count >= per_category_limit:
                break

    return gadgets

def _detect_arch(raw_data: bytes) -> tuple:
    """Detect architecture and pointer width from ELF or PE header."""
    if raw_data[:4] == b"\x7fELF" and len(raw_data) >= 20:
        ei_class = raw_data[4]
        e_machine = struct.unpack("<H", raw_data[18:20])[0]
        if e_machine == 0x3E:
            return ("x64", 8)
        if e_machine == 0x03:
            return ("x86", 4)
        if e_machine == 0xB7:
            return ("arm64", 8)
        if e_machine == 0x28:
            return ("arm32", 4)
        if e_machine == 0x08:
            return ("mips", 4)
        return ("x64" if ei_class == 2 else "x86", 8 if ei_class == 2 else 4)
    if raw_data[:2] == b"MZ" and len(raw_data) >= 0x40:
        pe_off = struct.unpack("<I", raw_data[0x3C:0x40])[0]
        if pe_off + 6 <= len(raw_data) and raw_data[pe_off:pe_off + 4] == b"PE\x00\x00":
            mach = struct.unpack("<H", raw_data[pe_off + 4:pe_off + 6])[0]
            if mach == 0x8664:
                return ("x64", 8)
            if mach == 0x014C:
                return ("x86", 4)
            if mach == 0xAA64:
                return ("arm64", 8)
    return ("x64", 8)


def _scan_with_capstone(exec_sections: list, raw_data: bytes, per_category_limit: int = 50) -> list:
    """Use Capstone multi-arch disassembler when installed to locate return-ending instruction sequences."""
    try:
        import capstone  # type: ignore
    except ImportError:
        return []

    arch_name, _ = _detect_arch(raw_data)
    cfg_map = {
        "x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64, b"\xc3", 12),
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32, b"\xc3", 10),
        "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM, b"\xc0\x03\x5f\xd6", 16),
    }
    if arch_name not in cfg_map:
        return []
    cs_arch, cs_mode, ret_seq, max_back = cfg_map[arch_name]
    md = capstone.Cs(cs_arch, cs_mode)
    gadgets = []
    seen_addrs = set()
    cat_counts = {}

    def classify_seq(insns_text: str) -> tuple:
        low = insns_text.lower()
        if arch_name in ("x64", "x86"):
            if low.startswith("pop rdi;") or low.startswith("pop ebx;"):
                return ("ARG1_CONTROL", low)
            if low.startswith("pop rsi;"):
                return ("ARG2_CONTROL", low)
            if low.startswith("pop rdx;"):
                return ("ARG3_CONTROL", low)
            if low.startswith("pop rax;"):
                return ("RAX_CONTROL", low)
            if "pop rsp" in low or "leave;" in low or "xchg" in low and "rsp" in low:
                return ("STACK_PIVOT", low)
            if "syscall" in low or "int 0x80" in low:
                return ("SYSCALL", low)
            if "ret" == low:
                return ("ALIGNMENT_RET", low)
        elif arch_name == "arm64":
            if "ldp" in low or "x0" in low:
                return ("ARG1_CONTROL", low)
            if "svc" in low:
                return ("SYSCALL", low)
            if low == "ret":
                return ("ALIGNMENT_RET", low)
        return ("", "")

    step = 4 if arch_name == "arm64" else 1
    for vaddr_base, sec_bytes in exec_sections:
        start = 0
        while True:
            pos = sec_bytes.find(ret_seq, start)
            if pos < 0:
                break
            start = pos + 1
            for back in range(0, max_back + 1, step):
                off = pos - back
                if off < 0:
                    break
                if arch_name == "arm64" and (off % 4 != 0):
                    continue
                chunk = sec_bytes[off:pos + len(ret_seq)]
                insns = list(md.disasm(chunk, vaddr_base + off))
                if not insns:
                    continue
                last = insns[-1]
                if last.mnemonic.lower() not in ("ret", "retq"):
                    continue
                if sum(i.size for i in insns) != len(chunk):
                    continue
                seq_str = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in insns)
                cap, desc = classify_seq(seq_str)
                if not cap:
                    continue
                if per_category_limit > 0 and cat_counts.get(cap, 0) >= per_category_limit:
                    continue
                vaddr = vaddr_base + off
                if vaddr in seen_addrs:
                    continue
                seen_addrs.add(vaddr)
                cat_counts[cap] = cat_counts.get(cap, 0) + 1
                gadgets.append({
                    "vaddr": f"0x{vaddr:x}",
                    "offset": f"0x{vaddr:x}",
                    "arch": arch_name,
                    "description": desc,
                    "capability": cap,
                    "bytes": chunk.hex(),
                })
                if len(gadgets) >= 200:
                    return gadgets
    return gadgets


def filter_gadgets_badchars(gadgets: list, bad_chars: bytes = b"\x00\x0a\x0d", ptr_size: int = 8) -> list:
    """Filter out gadget addresses whose little-endian byte encoding contains restricted characters."""
    out = []
    bad_set = set(bad_chars or b"")
    for g in gadgets:
        try:
            addr = int(str(g.get("vaddr", "0")), 16)
            raw = struct.pack("<Q" if ptr_size == 8 else "<I", addr)
            if not any(b in bad_set for b in raw):
                out.append(g)
        except Exception:
            continue
    return out


def main():
    parser = argparse.ArgumentParser(description="ROP Gadget & Cyclic Offset Solver")
    parser.add_argument("--binary", help="Target binary to scan for ROP gadgets")
    parser.add_argument("--pattern-len", type=int, help="Generate cyclic pattern of given length")
    parser.add_argument("--find-offset", help="Hex address or string needle to find in cyclic pattern")

    args = parser.parse_args()

    result = {"status": "success"}

    if args.pattern_len:
        pat = generate_cyclic_pattern(args.pattern_len)
        result["cyclic_pattern"] = pat.decode("utf-8", errors="replace")
        result["pattern_length"] = len(pat)

    if args.find_offset:
        offset = find_cyclic_offset(args.find_offset)
        result["needle"] = args.find_offset
        result["offset"] = offset
        result["found"] = offset != -1

    if args.binary:
        gadgets = scan_rop_gadgets(args.binary)
        result["binary"] = os.path.abspath(args.binary)
        result["gadget_count"] = len(gadgets)
        result["gadgets"] = gadgets

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
