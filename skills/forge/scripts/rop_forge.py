#!/usr/bin/env python3
"""
rop_forge.py - ROP Gadget Finder & De Bruijn Cyclic Pattern Solver
Discovers essential ROP gadgets and computes exact stack overwrite offsets.
"""

import argparse
import io
import json
import os
import re
import struct
import sys


def _resolve_int_env(name: str, default: int = 0) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return max(0, int(default))
    try:
        return max(0, int(raw))
    except Exception:
        return max(0, int(default))


def generate_cyclic_pattern(length=1024):
    """Generates a De Bruijn-like cyclic sequence for exact offset determination."""
    if length <= 0:
        return b""
    pattern = bytearray()
    for a in range(ord('A'), ord('Z') + 1):
        for b in range(ord('a'), ord('z') + 1):
            for c in range(ord('0'), ord('9') + 1):
                if len(pattern) >= length:
                    return bytes(pattern[:length])
                pattern.extend([a, b, c])
    if len(pattern) < length:
        for a in range(ord('A'), ord('Z') + 1):
            for b in range(ord('a'), ord('z') + 1):
                for c in range(ord('0'), ord('9') + 1):
                    for d in range(ord('a'), ord('z') + 1):
                        if len(pattern) >= length:
                            return bytes(pattern[:length])
                        pattern.extend([a, b, c, d])
    return bytes(pattern[:length])


def find_cyclic_offset(needle, length=16384, endian: str = "little"):
    """Finds the offset of a 4-byte or 8-byte needle within a cyclic pattern."""
    pattern = generate_cyclic_pattern(max(4096, int(length)))
    if isinstance(needle, str):
        s = needle.strip()
        if s.lower().startswith("0x"):
            try:
                val = int(s, 16)
                end_ch = ">" if endian == "big" else "<"
                if val > 0xffffffff:
                    needle_bytes = struct.pack(end_ch + "Q", val)
                else:
                    needle_bytes = struct.pack(end_ch + "I", val)
            except ValueError:
                return -1
        else:
            needle_bytes = s.encode("utf-8")
    elif isinstance(needle, (bytes, bytearray)):
        needle_bytes = bytes(needle)
    else:
        return -1

    if not needle_bytes:
        return -1
    return pattern.find(needle_bytes)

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


def scan_rop_gadgets(binary_path, per_category_limit=None, max_gadgets=None):
    """Scans executable ELF/PE sections for semantic ROP/JOP/SROP/stack-pivot gadgets. 0 = unbounded."""
    if not os.path.isfile(binary_path):
        return []

    if per_category_limit is None:
        per_category_limit = _resolve_int_env("ARTEX_ROP_PER_CATEGORY_LIMIT", 0)
    if max_gadgets is None:
        env_max = _resolve_int_env("ARTEX_ROP_MAX_GADGETS", 0)
        if env_max == 0:
            env_max = _resolve_int_env("ARTEX_TRUNCATE_LIMIT", 0)
        max_gadgets = env_max

    try:
        with open(binary_path, "rb") as f:
            data = f.read()
    except Exception:
        return []

    arch_name, _, endian = _detect_arch_full(data)
    exec_sections = _exec_sections_with_vaddr(binary_path, data)
    cs_gadgets = _scan_with_capstone(
        exec_sections,
        data,
        per_category_limit=int(per_category_limit),
        max_gadgets=int(max_gadgets),
    )
    if cs_gadgets:
        return cs_gadgets

    byte_patterns = [
        # x64
        ("x64", "little", b"\x5f\xc3", "pop rdi; ret", "ARG1_CONTROL"),
        ("x64", "little", b"\x5e\xc3", "pop rsi; ret", "ARG2_CONTROL"),
        ("x64", "little", b"\x5a\xc3", "pop rdx; ret", "ARG3_CONTROL"),
        ("x64", "little", b"\x59\xc3", "pop rcx; ret", "ARG4_CONTROL"),
        ("x64", "little", b"\x41\x58\xc3", "pop r8; ret", "ARG4_CONTROL"),
        ("x64", "little", b"\x41\x59\xc3", "pop r9; ret", "ARG4_CONTROL"),
        ("x64", "little", b"\x58\xc3", "pop rax; ret", "RAX_CONTROL"),
        ("x64", "little", b"\x5d\xc3", "pop rbp; ret", "RBP_CONTROL"),
        ("x64", "little", b"\x5c\xc3", "pop rsp; ret", "STACK_PIVOT"),
        ("x64", "little", b"\xc9\xc3", "leave; ret", "STACK_PIVOT"),
        ("x64", "little", b"\x48\x94\xc3", "xchg rax, rsp; ret", "STACK_PIVOT"),
        ("x64", "little", b"\x48\x89\x37\xc3", "mov [rdi], rsi; ret", "WRITE_WHAT_WHERE"),
        ("x64", "little", b"\x48\x89\x07\xc3", "mov [rdi], rax; ret", "WRITE_WHAT_WHERE"),
        ("x64", "little", b"\xff\xe0", "jmp rax", "JOP_DISPATCH"),
        ("x64", "little", b"\xff\xe7", "jmp rdi", "JOP_DISPATCH"),
        ("x64", "little", b"\xff\xe6", "jmp rsi", "JOP_DISPATCH"),
        ("x64", "little", b"\xff\xd0", "call rax", "JOP_DISPATCH"),
        ("x64", "little", b"\x0f\x05\xc3", "syscall; ret", "SYSCALL"),
        ("x64", "little", b"\x0f\x05", "syscall", "SYSCALL"),
        ("x64", "little", b"\xc3", "ret", "ALIGNMENT_RET"),
        # x86-32
        ("x86", "little", b"\x5b\xc3", "pop ebx; ret", "ARG1_CONTROL"),
        ("x86", "little", b"\x59\xc3", "pop ecx; ret", "ARG2_CONTROL"),
        ("x86", "little", b"\x5a\xc3", "pop edx; ret", "ARG3_CONTROL"),
        ("x86", "little", b"\x58\xc3", "pop eax; ret", "RAX_CONTROL"),
        ("x86", "little", b"\x5d\xc3", "pop ebp; ret", "STACK_PIVOT"),
        ("x86", "little", b"\x5c\xc3", "pop esp; ret", "STACK_PIVOT"),
        ("x86", "little", b"\xc9\xc3", "leave; ret", "STACK_PIVOT"),
        ("x86", "little", b"\x83\xc4\x08\xc3", "add esp, 8; ret", "STACK_PIVOT"),
        ("x86", "little", b"\x89\x07\xc3", "mov [edi], eax; ret", "WRITE_WHAT_WHERE"),
        ("x86", "little", b"\xff\xe0", "jmp eax", "JOP_DISPATCH"),
        ("x86", "little", b"\xff\xe3", "jmp ebx", "JOP_DISPATCH"),
        ("x86", "little", b"\xcd\x80", "int 0x80", "INT80"),
        ("x86", "little", b"\xc3", "ret", "ALIGNMENT_RET"),
        # arm64
        ("arm64", "little", b"\xc0\x03\x5f\xd6", "ret (arm64)", "ALIGNMENT_RET"),
        ("arm64", "little", b"\x01\x00\x00\xd4", "svc #0 (arm64)", "SYSCALL"),
        ("arm64", "little", b"\x00\x00\x1f\xd6", "br x0 (arm64)", "JOP_DISPATCH"),
        ("arm64", "little", b"\x00\x02\x1f\xd6", "br x16 (arm64)", "JOP_DISPATCH"),
        # arm32 LE & BE
        ("arm32", "little", b"\x1e\xff\x2f\xe1", "bx lr (arm32)", "ALIGNMENT_RET"),
        ("arm32", "little", b"\x00\x80\xbd\xe8", "pop {pc} (arm32)", "ALIGNMENT_RET"),
        ("arm32", "little", b"\x01\x80\xbd\xe8", "pop {r0, pc} (arm32)", "ARG1_CONTROL"),
        ("arm32", "little", b"\x03\x80\xbd\xe8", "pop {r0, r1, pc} (arm32)", "ARG2_CONTROL"),
        ("arm32", "little", b"\x07\x80\xbd\xe8", "pop {r0, r1, r2, pc} (arm32)", "ARG3_CONTROL"),
        ("arm32", "little", b"\x80\x80\xbd\xe8", "pop {r7, pc} (arm32)", "RAX_CONTROL"),
        ("arm32", "little", b"\x10\x80\xbd\xe8", "pop {r4, pc} (arm32)", "STACK_PIVOT"),
        ("arm32", "little", b"\x10\xff\x2f\xe1", "bx r0 (arm32)", "JOP_DISPATCH"),
        ("arm32", "little", b"\x30\xff\x2f\xe1", "blx r0 (arm32)", "JOP_DISPATCH"),
        ("arm32", "little", b"\x00\x00\x00\xef", "svc #0 (arm32)", "SYSCALL"),
        ("arm32", "big", b"\xe1\x2f\xff\x1e", "bx lr (arm32-be)", "ALIGNMENT_RET"),
        ("arm32", "big", b"\xe8\xbd\x80\x01", "pop {r0, pc} (arm32-be)", "ARG1_CONTROL"),
        ("arm32", "big", b"\xef\x00\x00\x00", "svc #0 (arm32-be)", "SYSCALL"),
        # mips LE & BE
        ("mips", "little", b"\x08\x00\xe0\x03", "jr $ra (mips)", "ALIGNMENT_RET"),
        ("mips", "little", b"\x09\xf8\x20\x03", "jalr $t9 (mips)", "JOP_DISPATCH"),
        ("mips", "little", b"\x08\x00\x20\x03", "jr $t9 (mips)", "JOP_DISPATCH"),
        ("mips", "little", b"\x0c\x00\x00\x00", "syscall (mips)", "SYSCALL"),
        ("mips", "big", b"\x03\xe0\x00\x08", "jr $ra (mips-be)", "ALIGNMENT_RET"),
        ("mips", "big", b"\x03\x20\xf8\x09", "jalr $t9 (mips-be)", "JOP_DISPATCH"),
        ("mips", "big", b"\x03\x20\x00\x08", "jr $t9 (mips-be)", "JOP_DISPATCH"),
        ("mips", "big", b"\x00\x00\x00\x0c", "syscall (mips-be)", "SYSCALL"),
    ]

    gadgets = []
    seen_addrs = set()
    for pat_arch, pat_end, pat, desc, cap in byte_patterns:
        if pat_arch != arch_name or pat_end != endian:
            continue
        cat_count = 0
        for vaddr_base, sec_bytes in exec_sections:
            for m in re.finditer(re.escape(pat), sec_bytes):
                if arch_name in ("arm64", "arm32", "mips") and (m.start() % 4 != 0):
                    continue
                vaddr = vaddr_base + m.start()
                if vaddr in seen_addrs:
                    continue
                seen_addrs.add(vaddr)
                gadgets.append({
                    "vaddr": f"0x{vaddr:x}",
                    "offset": f"0x{vaddr:x}",
                    "arch": arch_name,
                    "endian": endian,
                    "description": desc,
                    "capability": cap,
                    "bytes": pat.hex()
                })
                cat_count += 1
                if max_gadgets > 0 and len(gadgets) >= max_gadgets:
                    return gadgets
                if per_category_limit > 0 and cat_count >= per_category_limit:
                    break
            if per_category_limit > 0 and cat_count >= per_category_limit:
                break

    return gadgets


def _detect_arch_full(raw_data: bytes) -> tuple:
    """Detect (arch, ptr_size, endian) from ELF or PE header."""
    if raw_data[:4] == b"\x7fELF" and len(raw_data) >= 20:
        ei_class = raw_data[4]
        endian = "big" if raw_data[5] == 2 else "little"
        ech = ">" if endian == "big" else "<"
        e_machine = struct.unpack(ech + "H", raw_data[18:20])[0]
        if e_machine == 0x3E:
            return ("x64", 8, endian)
        if e_machine == 0x03:
            return ("x86", 4, endian)
        if e_machine == 0xB7:
            return ("arm64", 8, endian)
        if e_machine == 0x28:
            return ("arm32", 4, endian)
        if e_machine == 0x08:
            return ("mips", 8 if ei_class == 2 else 4, endian)
        return ("x64" if ei_class == 2 else "x86", 8 if ei_class == 2 else 4, endian)
    if raw_data[:2] == b"MZ" and len(raw_data) >= 0x40:
        pe_off = struct.unpack("<I", raw_data[0x3C:0x40])[0]
        if pe_off + 6 <= len(raw_data) and raw_data[pe_off:pe_off + 4] == b"PE\x00\x00":
            mach = struct.unpack("<H", raw_data[pe_off + 4:pe_off + 6])[0]
            if mach == 0x8664:
                return ("x64", 8, "little")
            if mach == 0x014C:
                return ("x86", 4, "little")
            if mach == 0xAA64:
                return ("arm64", 8, "little")
            if mach in (0x01C0, 0x01C4):
                return ("arm32", 4, "little")
    return ("x64", 8, "little")


def _detect_arch(raw_data: bytes) -> tuple:
    """Detect architecture and pointer width from ELF or PE header."""
    arch, ptr_size, _ = _detect_arch_full(raw_data)
    return (arch, ptr_size)


def _classify_gadget_text(arch_name: str, insns_text: str) -> tuple:
    low = " ".join(insns_text.lower().split())
    if arch_name in ("x64", "x86"):
        if re.search(r"\b(?:syscall|int\s+0x80|sysenter)\b", low):
            if "rax" in low or "eax" in low:
                return ("SROP_OR_SYSCALL", low)
            return ("SYSCALL" if "syscall" in low or "sysenter" in low else "INT80", low)
        if re.search(r"\b(?:pop\s+[re]?sp|leave\b|xchg\s+[^;]*[re]?sp|mov\s+[re]?sp\b|add\s+[re]?sp\b)", low):
            return ("STACK_PIVOT", low)
        if re.search(r"\bmov\s+(?:qword|dword|byte)?\s*(?:ptr\s*)?\[[^\]]+\]\s*,", low):
            return ("WRITE_WHAT_WHERE", low)
        if re.search(r"(?:^|;\s*)(?:jmp|call)\s+(?:r|e)[a-z0-9]+", low) or re.search(r"(?:^|;\s*)(?:jmp|call)\s+.*\[", low):
            return ("JOP_DISPATCH", low)
        if low.startswith("pop rdi;") or low.startswith("pop ebx;"):
            return ("ARG1_CONTROL", low)
        if low.startswith("pop rsi;") or low.startswith("pop ecx;"):
            return ("ARG2_CONTROL", low)
        if low.startswith("pop rdx;") or low.startswith("pop edx;"):
            return ("ARG3_CONTROL", low)
        if low.startswith("pop rcx;") or low.startswith("pop r8;") or low.startswith("pop r9;"):
            return ("ARG4_CONTROL", low)
        if low.startswith("pop rax;") or low.startswith("pop eax;"):
            return ("RAX_CONTROL", low)
        if low.startswith("pop rbp;") or low.startswith("pop ebp;"):
            return ("RBP_CONTROL", low)
        if low == "ret" or low.startswith("ret "):
            return ("ALIGNMENT_RET", low)
    elif arch_name == "arm64":
        if "svc" in low:
            return ("SYSCALL", low)
        if re.search(r"\b(?:mov\s+sp,|add\s+sp,)\b", low):
            return ("STACK_PIVOT", low)
        if re.search(r"\bstr\s+", low):
            return ("WRITE_WHAT_WHERE", low)
        if re.search(r"\b(?:br|blr)\s+x\d+", low):
            return ("JOP_DISPATCH", low)
        if "x0" in low and ("ldp" in low or "ldr" in low):
            return ("ARG1_CONTROL", low)
        if "x1" in low and ("ldp" in low or "ldr" in low):
            return ("ARG2_CONTROL", low)
        if "x2" in low and ("ldp" in low or "ldr" in low):
            return ("ARG3_CONTROL", low)
        if "x8" in low and ("ldp" in low or "ldr" in low):
            return ("RAX_CONTROL", low)
        if low == "ret":
            return ("ALIGNMENT_RET", low)
    elif arch_name == "arm32":
        if "svc" in low:
            return ("SYSCALL", low)
        if re.search(r"\b(?:mov\s+sp,|add\s+sp,|pop\s+\{[^}]*sp)\b", low):
            return ("STACK_PIVOT", low)
        if re.search(r"\bstr\s+", low):
            return ("WRITE_WHAT_WHERE", low)
        if re.search(r"\b(?:bx|blx)\s+r\d+", low) and low != "bx lr":
            return ("JOP_DISPATCH", low)
        if "r0" in low and ("pop" in low or "ldr" in low):
            return ("ARG1_CONTROL", low)
        if "r1" in low and ("pop" in low or "ldr" in low):
            return ("ARG2_CONTROL", low)
        if "r2" in low and ("pop" in low or "ldr" in low):
            return ("ARG3_CONTROL", low)
        if "r7" in low and ("pop" in low or "ldr" in low):
            return ("RAX_CONTROL", low)
        if low in ("bx lr", "pop {pc}", "pop {fp, pc}", "pop {r4, pc}"):
            return ("ALIGNMENT_RET", low)
    elif arch_name == "mips":
        if "syscall" in low:
            return ("SYSCALL", low)
        if re.search(r"\b(?:move\s+\$sp|addiu\s+\$sp)\b", low):
            return ("STACK_PIVOT", low)
        if re.search(r"\bsw\s+", low):
            return ("WRITE_WHAT_WHERE", low)
        if re.search(r"\b(?:jr|jalr)\s+\$(?:t9|s\d|a\d|v\d)", low):
            return ("JOP_DISPATCH", low)
        if "$a0" in low and "lw" in low:
            return ("ARG1_CONTROL", low)
        if "$a1" in low and "lw" in low:
            return ("ARG2_CONTROL", low)
        if "$a2" in low and "lw" in low:
            return ("ARG3_CONTROL", low)
        if "$v0" in low and "lw" in low:
            return ("RAX_CONTROL", low)
        if low.startswith("jr $ra"):
            return ("ALIGNMENT_RET", low)
    return ("", "")


def _scan_with_capstone(exec_sections: list, raw_data: bytes, per_category_limit: int = 0, max_gadgets: int = 0) -> list:
    """Use Capstone multi-arch disassembler when installed to locate ROP/JOP/SROP/stack-pivot sequences."""
    try:
        import capstone  # type: ignore
    except ImportError:
        return []

    arch_name, _, endian = _detect_arch_full(raw_data)
    end_mode = capstone.CS_MODE_BIG_ENDIAN if endian == "big" else capstone.CS_MODE_LITTLE_ENDIAN
    cfg_map = {
        "x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64, [b"\xc3", b"\x0f\x05", b"\xff\xe0", b"\xff\xe7", b"\xff\xd0", b"\xff\xd7"], 12, 1),
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32, [b"\xc3", b"\xcd\x80", b"\xff\xe0", b"\xff\xe3", b"\xff\xd0"], 10, 1),
        "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM, [b"\xc0\x03\x5f\xd6", b"\x01\x00\x00\xd4"], 16, 4),
        "arm32": (
            capstone.CS_ARCH_ARM,
            capstone.CS_MODE_ARM | end_mode,
            ([b"\x1e\xff\x2f\xe1", b"\x00\x00\x00\xef"] if endian == "little" else [b"\xe1\x2f\xff\x1e", b"\xef\x00\x00\x00"]),
            16,
            4,
        ),
        "mips": (
            capstone.CS_ARCH_MIPS,
            capstone.CS_MODE_MIPS32 | end_mode,
            ([b"\x08\x00\xe0\x03", b"\x0c\x00\x00\x00", b"\x09\xf8\x20\x03"] if endian == "little" else [b"\x03\xe0\x00\x08", b"\x00\x00\x00\x0c", b"\x03\x20\xf8\x09"]),
            16,
            4,
        ),
    }
    if arch_name not in cfg_map:
        return []
    cs_arch, cs_mode, terminators, max_back, step = cfg_map[arch_name]
    md = capstone.Cs(cs_arch, cs_mode)
    gadgets = []
    seen_addrs = set()
    cat_counts = {}

    for vaddr_base, sec_bytes in exec_sections:
        for term in terminators:
            start = 0
            while True:
                pos = sec_bytes.find(term, start)
                if pos < 0:
                    break
                start = pos + step
                if step > 1 and (pos % step != 0):
                    continue
                for back in range(0, max_back + 1, step):
                    off = pos - back
                    if off < 0:
                        break
                    end_pos = pos + len(term)
                    if arch_name == "mips" and term != terminators[1] and end_pos + 4 <= len(sec_bytes):
                        chunk = sec_bytes[off:end_pos + 4]
                    else:
                        chunk = sec_bytes[off:end_pos]
                    insns = list(md.disasm(chunk, vaddr_base + off))
                    if not insns:
                        continue
                    if sum(i.size for i in insns) != len(chunk):
                        continue
                    seq_str = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in insns)
                    cap, desc = _classify_gadget_text(arch_name, seq_str)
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
                        "endian": endian,
                        "description": desc,
                        "capability": cap,
                        "bytes": chunk.hex(),
                    })
                    if max_gadgets > 0 and len(gadgets) >= max_gadgets:
                        return gadgets
    return gadgets


def filter_gadgets_badchars(gadgets: list, bad_chars: bytes = b"\x00\x0a\x0d", ptr_size: int = 8, endian: str = "little") -> list:
    """Filter out gadget addresses whose byte encoding contains restricted characters."""
    out = []
    bad_set = set(bad_chars or b"")
    end_ch = ">" if endian == "big" else "<"
    fmt = end_ch + ("Q" if ptr_size == 8 else "I")
    for g in gadgets:
        try:
            addr = int(str(g.get("vaddr", "0")), 16)
            raw = struct.pack(fmt, addr)
            if not any(b in bad_set for b in raw):
                out.append(g)
        except Exception:
            continue
    return out


def synthesize_rop_chains(gadgets: list, arch: str = "x64") -> dict:
    """Assemble candidate ROP, stack-pivot, SROP, JOP, and write-what-where chains from discovered gadgets."""
    by_cap = {}
    for g in gadgets:
        cap = g.get("capability", "")
        if cap and cap not in by_cap:
            by_cap[cap] = g

    chains = {}
    syscall_g = by_cap.get("SYSCALL") or by_cap.get("INT80") or by_cap.get("SROP_OR_SYSCALL")
    if syscall_g and ("ARG1_CONTROL" in by_cap or "RAX_CONTROL" in by_cap):
        seq = [
            by_cap.get(k)
            for k in ("ARG1_CONTROL", "ARG2_CONTROL", "ARG3_CONTROL", "RAX_CONTROL")
            if k in by_cap
        ]
        seq.append(syscall_g)
        chains["rop_syscall"] = {"viable": True, "steps": seq}

    if "STACK_PIVOT" in by_cap:
        seq = [by_cap["STACK_PIVOT"]]
        if "ALIGNMENT_RET" in by_cap:
            seq.append(by_cap["ALIGNMENT_RET"])
        chains["stack_pivot"] = {"viable": True, "steps": seq}

    sigret_nr = {"x64": 15, "x86": 119, "arm64": 139, "arm32": 119, "mips": 4119}.get(arch, 15)
    if syscall_g and ("RAX_CONTROL" in by_cap or "SROP_OR_SYSCALL" in by_cap):
        seq = []
        if "RAX_CONTROL" in by_cap:
            seq.append(by_cap["RAX_CONTROL"])
        seq.append(syscall_g)
        chains["srop"] = {"viable": True, "rt_sigreturn_syscall": sigret_nr, "steps": seq}

    if "JOP_DISPATCH" in by_cap:
        chains["jop_dispatch"] = {"viable": True, "steps": [by_cap["JOP_DISPATCH"]]}

    if "WRITE_WHAT_WHERE" in by_cap:
        seq = [by_cap[k] for k in ("ARG1_CONTROL", "ARG2_CONTROL", "RAX_CONTROL") if k in by_cap]
        seq.append(by_cap["WRITE_WHAT_WHERE"])
        chains["write_what_where"] = {"viable": True, "steps": seq}

    return chains


def main():
    parser = argparse.ArgumentParser(description="Multi-Arch ROP/JOP/SROP Gadget & Cyclic Offset Solver")
    parser.add_argument("--binary", help="Target binary to scan for gadgets")
    parser.add_argument("--pattern-len", type=int, help="Generate cyclic pattern of given length")
    parser.add_argument("--find-offset", help="Hex address or string needle to find in cyclic pattern")
    parser.add_argument("--per-category-limit", type=int, default=-1, help="Max gadgets per category (0 = unlimited)")
    parser.add_argument("--max-gadgets", type=int, default=-1, help="Max total gadgets (0 = unlimited)")

    args = parser.parse_args()

    if not args.binary and args.pattern_len is None and not args.find_offset:
        print(json.dumps({"status": "error", "error": "Provide --binary, --pattern-len, or --find-offset."}, indent=2))
        sys.exit(2)

    result = {"status": "success"}

    if args.pattern_len is not None:
        if args.pattern_len <= 0:
            print(json.dumps({"status": "error", "error": "--pattern-len must be positive."}, indent=2))
            sys.exit(2)
        pat = generate_cyclic_pattern(args.pattern_len)
        result["cyclic_pattern"] = pat.decode("utf-8", errors="replace")
        result["pattern_length"] = len(pat)

    endian = "little"
    if args.binary:
        if not os.path.isfile(args.binary):
            print(json.dumps({"status": "error", "binary": args.binary, "error": f"Target binary not found: {args.binary}"}, indent=2))
            sys.exit(1)
        try:
            with open(args.binary, "rb") as bf:
                arch_name, ptr_size, endian = _detect_arch_full(bf.read(4096))
        except Exception as exc:
            print(json.dumps({"status": "error", "binary": args.binary, "error": f"Failed to read binary: {exc}"}, indent=2))
            sys.exit(1)

        per_cat = None if args.per_category_limit < 0 else args.per_category_limit
        max_g = None if args.max_gadgets < 0 else args.max_gadgets
        gadgets = scan_rop_gadgets(args.binary, per_category_limit=per_cat, max_gadgets=max_g)
        result["binary"] = os.path.abspath(args.binary)
        result["arch"] = arch_name
        result["ptr_size"] = ptr_size
        result["endian"] = endian
        result["gadget_count"] = len(gadgets)
        result["gadgets"] = gadgets
        result["chains"] = synthesize_rop_chains(gadgets, arch=arch_name)

    if args.find_offset:
        offset = find_cyclic_offset(args.find_offset, endian=endian)
        result["needle"] = args.find_offset
        result["offset"] = offset
        result["found"] = offset != -1

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
