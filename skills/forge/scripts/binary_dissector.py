#!/usr/bin/env python3
"""
binary_dissector.py - Autonomous Binary Disassembly & Fault Instruction Analyzer
Analyzes basic blocks around crash and target addresses using Capstone,
extracts branch operands, register dependencies, and identifies memory access primitives.
"""

import os
import sys
import io
import json
import shutil
import subprocess
import argparse
from pathlib import Path


def _resolve_sym_limit(default_limit: int = 120) -> int:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return max(0, int(default_limit))
    try:
        return max(0, int(raw))
    except Exception:
        return max(0, int(default_limit))


def inspect_binary_metadata(binary_path: str) -> dict:
    """Parse ELF/PE sections, entry point, arch, security mitigations, and dynamic imports/exports."""
    meta = {
        "format": "unknown",
        "arch": "x86_64",
        "bits": 64,
        "endian": "little",
        "mitigations": {"nx": False, "pie": False, "relro": "none", "canary": False, "cfg": False, "safeseh": False},
        "exec_sections": [],
        "imports": [],
        "exports": [],
    }
    try:
        raw = Path(binary_path).read_bytes()
    except Exception:
        return meta

    sym_limit = _resolve_sym_limit(120)

    if raw[:4] == b"\x7fELF":
        meta["format"] = "ELF"
        parsed_elf = False
        try:
            from elftools.elf.elffile import ELFFile
            elf = ELFFile(io.BytesIO(raw))
            em = str(elf.header.get("e_machine", "")).upper()
            meta["bits"] = elf.elfclass
            meta["endian"] = "little" if elf.little_endian else "big"
            meta["entry_point"] = hex(int(elf.header.get("e_entry", 0)))
            if "386" in em:
                meta["arch"] = "x86"
            elif "AARCH64" in em:
                meta["arch"] = "arm64"
            elif "ARM" in em:
                meta["arch"] = "arm"
            elif "MIPS" in em:
                meta["arch"] = "mips"
            else:
                meta["arch"] = "x86_64"
            meta["mitigations"]["pie"] = str(elf.header.get("e_type", "")) == "ET_DYN"
            has_relro = has_bind_now = False
            for seg in elf.iter_segments():
                st = str(seg.header.get("p_type", ""))
                if st == "PT_GNU_STACK" and (int(seg.header.get("p_flags", 0)) & 0x1) == 0:
                    meta["mitigations"]["nx"] = True
                elif st == "PT_GNU_RELRO":
                    has_relro = True
            seen_imports = set()
            seen_exports = set()
            for sec in elf.iter_sections():
                sh_flags = int(sec.header.get("sh_flags", 0))
                if sh_flags & 0x4:  # SHF_EXECINSTR
                    meta["exec_sections"].append({
                        "name": sec.name,
                        "vaddr": int(sec.header.get("sh_addr", 0)),
                        "offset": int(sec.header.get("sh_offset", 0)),
                        "size": int(sec.header.get("sh_size", 0)),
                    })
                if sec.name == ".dynamic":
                    for tag in sec.iter_tags():
                        if str(tag.entry.d_tag) == "DT_BIND_NOW":
                            has_bind_now = True
                if sec.name in (".dynsym", ".symtab"):
                    for sym in sec.iter_symbols():
                        if not sym.name:
                            continue
                        if "__stack_chk_fail" in sym.name:
                            meta["mitigations"]["canary"] = True
                        if sym.entry.st_shndx == "SHN_UNDEF":
                            if sym.name not in seen_imports and (sym_limit == 0 or len(meta["imports"]) < sym_limit):
                                seen_imports.add(sym.name)
                                meta["imports"].append(sym.name)
                        elif str(sym.entry.st_info.bind) in ("STB_GLOBAL", "STB_WEAK"):
                            if sym.name not in seen_exports and (sym_limit == 0 or len(meta["exports"]) < sym_limit):
                                seen_exports.add(sym.name)
                                meta["exports"].append(sym.name)
            if has_relro:
                meta["mitigations"]["relro"] = "full" if has_bind_now else "partial"
            parsed_elf = True
        except Exception:
            pass
        if not parsed_elf and len(raw) >= 52:
            try:
                import struct
                ei_class = raw[4]
                endian = "big" if raw[5] == 2 else "little"
                ech = ">" if endian == "big" else "<"
                meta["bits"] = 64 if ei_class == 2 else 32
                meta["endian"] = endian
                e_type, e_machine = struct.unpack_from(ech + "HH", raw, 16)
                meta["mitigations"]["pie"] = (e_type == 3)
                if e_machine == 0x03:
                    meta["arch"] = "x86"
                elif e_machine == 0xB7:
                    meta["arch"] = "arm64"
                elif e_machine == 0x28:
                    meta["arch"] = "arm"
                elif e_machine == 0x08:
                    meta["arch"] = "mips"
                else:
                    meta["arch"] = "x86_64"
                if ei_class == 2 and len(raw) >= 64:
                    e_entry = struct.unpack_from(ech + "Q", raw, 24)[0]
                    e_shoff = struct.unpack_from(ech + "Q", raw, 40)[0]
                    e_shentsize, e_shnum = struct.unpack_from(ech + "HH", raw, 58)
                else:
                    e_entry = struct.unpack_from(ech + "I", raw, 24)[0]
                    e_shoff = struct.unpack_from(ech + "I", raw, 32)[0]
                    e_shentsize, e_shnum = struct.unpack_from(ech + "HH", raw, 46)
                meta["entry_point"] = hex(e_entry)
                if e_shoff and e_shentsize and e_shoff + e_shnum * e_shentsize <= len(raw):
                    for i in range(e_shnum):
                        sh = e_shoff + i * e_shentsize
                        if ei_class == 2:
                            sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(ech + "QQQQ", raw, sh + 8)
                        else:
                            sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(ech + "IIII", raw, sh + 8)
                        if sh_flags & 0x4:
                            meta["exec_sections"].append({
                                "name": f"sec_{i}",
                                "vaddr": sh_addr,
                                "offset": sh_offset,
                                "size": sh_size,
                            })
            except Exception:
                pass
    elif raw[:2] == b"MZ":
        meta["format"] = "PE"
        parsed_pe = False
        try:
            import pefile
            pe = pefile.PE(data=raw)
            img_base = int(pe.OPTIONAL_HEADER.ImageBase)
            mach = int(pe.FILE_HEADER.Machine)
            if mach == 0x14c:
                meta["arch"], meta["bits"] = "x86", 32
            elif mach == 0xaa64:
                meta["arch"], meta["bits"] = "arm64", 64
            else:
                meta["arch"], meta["bits"] = "x86_64", 64
            meta["entry_point"] = hex(img_base + int(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
            dll_ch = int(pe.OPTIONAL_HEADER.DllCharacteristics)
            meta["mitigations"]["nx"] = bool(dll_ch & 0x0100)
            meta["mitigations"]["pie"] = bool(dll_ch & 0x0040)
            meta["mitigations"]["cfg"] = bool(dll_ch & 0x4000)
            meta["mitigations"]["safeseh"] = bool(dll_ch & 0x0400)
            if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
                lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
                meta["mitigations"]["canary"] = bool(getattr(lc, "SecurityCookie", 0))
            for sec in pe.sections:
                if sec.Characteristics & 0x20000000:
                    meta["exec_sections"].append({
                        "name": sec.Name.decode("ascii", "ignore").strip("\x00"),
                        "vaddr": img_base + int(sec.VirtualAddress),
                        "offset": int(sec.PointerToRawData),
                        "size": int(sec.SizeOfRawData),
                    })
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode("utf-8", "replace") if entry.dll else ""
                    for imp in entry.imports:
                        if sym_limit > 0 and len(meta["imports"]) >= sym_limit:
                            break
                        imp_name = imp.name.decode("utf-8", "replace") if imp.name else f"ord#{imp.ordinal}"
                        meta["imports"].append(f"{dll_name}!{imp_name}" if dll_name else imp_name)
                    if sym_limit > 0 and len(meta["imports"]) >= sym_limit:
                        break
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and getattr(pe.DIRECTORY_ENTRY_EXPORT, "symbols", None):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if sym_limit > 0 and len(meta["exports"]) >= sym_limit:
                        break
                    exp_name = exp.name.decode("utf-8", "replace") if exp.name else f"ord#{exp.ordinal}"
                    meta["exports"].append(exp_name)
            parsed_pe = True
        except Exception:
            pass
        if not parsed_pe and len(raw) >= 0x40:
            try:
                import struct
                pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
                if pe_off + 24 < len(raw) and raw[pe_off:pe_off + 4] == b"PE\x00\x00":
                    mach, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
                    opt_off = pe_off + 24
                    magic = struct.unpack_from("<H", raw, opt_off)[0] if opt_off + 2 <= len(raw) else 0x20B
                    if mach == 0x14C:
                        meta["arch"], meta["bits"] = "x86", 32
                    elif mach == 0xAA64:
                        meta["arch"], meta["bits"] = "arm64", 64
                    else:
                        meta["arch"], meta["bits"] = "x86_64", 64
                    ep_rva = struct.unpack_from("<I", raw, opt_off + 16)[0] if opt_off + 20 <= len(raw) else 0
                    if magic == 0x10B and opt_off + 72 <= len(raw):
                        img_base = struct.unpack_from("<I", raw, opt_off + 28)[0]
                        dll_ch = struct.unpack_from("<H", raw, opt_off + 70)[0]
                    elif opt_off + 72 <= len(raw):
                        img_base = struct.unpack_from("<Q", raw, opt_off + 24)[0]
                        dll_ch = struct.unpack_from("<H", raw, opt_off + 70)[0]
                    else:
                        img_base, dll_ch = 0x140000000, 0
                    meta["entry_point"] = hex(img_base + ep_rva)
                    meta["mitigations"]["nx"] = bool(dll_ch & 0x0100)
                    meta["mitigations"]["pie"] = bool(dll_ch & 0x0040)
                    meta["mitigations"]["cfg"] = bool(dll_ch & 0x4000)
                    sec_off = opt_off + opt_sz
                    for idx_s in range(nsec):
                        sh = sec_off + idx_s * 40
                        if sh + 40 > len(raw):
                            break
                        sname = raw[sh:sh + 8].decode("ascii", "ignore").strip("\x00")
                        vsz, rva, rsz, rptr, _, _, _, _, ch = struct.unpack_from("<IIIIIIII", raw, sh + 8) if False else (
                            struct.unpack_from("<IIII", raw, sh + 8) + (0, 0, 0, 0) + (struct.unpack_from("<I", raw, sh + 36)[0],)
                        )
                        if ch & 0x20000000:
                            meta["exec_sections"].append({
                                "name": sname,
                                "vaddr": img_base + rva,
                                "offset": rptr,
                                "size": rsz or vsz,
                            })
            except Exception:
                pass
    return meta


class MissingDependencyError(ImportError):
    """Raised when a required native analysis module (e.g. capstone) is missing."""


def disassemble_with_capstone(binary_path: str, target_addr: int, window: int = 10, raise_missing: bool = False) -> list:
    """Disassembles instructions around target_addr using exact ELF/PE virtual address mapping & Capstone."""
    try:
        import capstone
    except ImportError as exc:
        if raise_missing:
            raise MissingDependencyError(f"ModuleNotFoundError: No module named 'capstone' ({exc})") from exc
        return []

    try:
        with open(binary_path, "rb") as f:
            data = f.read()
    except Exception:
        return []

    meta = inspect_binary_metadata(binary_path)
    arch, bits, endian = meta["arch"], meta["bits"], meta["endian"]
    if arch == "arm64":
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    elif arch == "arm":
        arm_mode = capstone.CS_MODE_THUMB if (target_addr & 1) else capstone.CS_MODE_ARM
        target_addr &= ~1
        md = capstone.Cs(capstone.CS_ARCH_ARM, arm_mode)
    elif arch == "mips":
        mode = capstone.CS_MODE_MIPS64 if bits == 64 else capstone.CS_MODE_MIPS32
        mode |= capstone.CS_MODE_LITTLE_ENDIAN if endian == "little" else capstone.CS_MODE_BIG_ENDIAN
        md = capstone.Cs(capstone.CS_ARCH_MIPS, mode)
    elif arch == "x86":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    else:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    # Map virtual address -> file offset (supporting PIE runtime VA rebasing via section offsets)
    offset = None
    sec_bounds = (0, len(data))
    for sec in meta["exec_sections"]:
        va, off, sz = sec["vaddr"], sec["offset"], sec["size"]
        if va <= target_addr < va + sz:
            offset = off + (target_addr - va)
            sec_bounds = (max(0, off), min(len(data), off + sz))
            break
    if offset is None and meta["mitigations"].get("pie") and meta["exec_sections"]:
        for runtime_base in (0x555555554000, 0x7ff600000000, 0x400000):
            if target_addr > runtime_base:
                rel_va = target_addr - runtime_base
                for sec in meta["exec_sections"]:
                    va, off, sz = sec["vaddr"], sec["offset"], sec["size"]
                    if va <= rel_va < va + sz:
                        offset = off + (rel_va - va)
                        sec_bounds = (max(0, off), min(len(data), off + sz))
                        break
                if offset is not None:
                    break
    if offset is None:
        offset = target_addr
        if target_addr > len(data):
            for base in [0x400000, 0x100000000, 0x1000, 0x0]:
                if target_addr >= base and (target_addr - base) < len(data):
                    offset = target_addr - base
                    break

    sec_lo, sec_hi = sec_bounds
    offset = max(sec_lo, min(offset, max(sec_lo, sec_hi - 1)))
    fwd_end = min(sec_hi, offset + max(16, window * 15))
    selected_insns = None

    if arch in ("arm64", "mips") or (arch == "arm" and not (target_addr & 1)):
        start_offset = max(sec_lo, offset - (window * 4))
        start_offset = offset - ((offset - start_offset) & ~3)
        chunk = data[start_offset:fwd_end]
        current_addr = target_addr - (offset - start_offset)
        selected_insns = list(md.disasm(chunk, current_addr))
    else:
        # Variable-length x86/x86_64/Thumb: find start alignment whose stream lands directly on target_addr
        ideal_back = window * 5
        anchor_lo = max(sec_lo, offset - ideal_back)
        for slide in range(0, min(16, offset - anchor_lo + 1)):
            cand_start = anchor_lo + slide
            chunk = data[cand_start:fwd_end]
            cand_addr = target_addr - (offset - cand_start)
            stream = list(md.disasm(chunk, cand_addr))
            if any(i.address == target_addr for i in stream):
                selected_insns = stream
                break
        if selected_insns is None:
            chunk = data[offset:fwd_end]
            selected_insns = list(md.disasm(chunk, target_addr))

    target_idx = next((idx for idx, i in enumerate(selected_insns) if i.address == target_addr), None)
    if target_idx is not None:
        lo_idx = max(0, target_idx - window)
        hi_idx = min(len(selected_insns), target_idx + window + 1)
        selected_insns = selected_insns[lo_idx:hi_idx]

    instructions = []

    cs_ac_write = getattr(capstone, "CS_AC_WRITE", 2)
    cs_ac_read = getattr(capstone, "CS_AC_READ", 1)
    cs_grp_jump = getattr(capstone, "CS_GRP_JUMP", 1)
    cs_grp_call = getattr(capstone, "CS_GRP_CALL", 2)
    cs_grp_ret = getattr(capstone, "CS_GRP_RET", 3)
    cs_grp_branch_rel = getattr(capstone, "CS_GRP_BRANCH_RELATIVE", 7)

    for insn in selected_insns:
        is_target = (insn.address == target_addr)
        mnemonic = insn.mnemonic.lower()
        groups = set(getattr(insn, "groups", []) or [])

        is_ret = (cs_grp_ret in groups) or mnemonic in ("ret", "retq", "retn", "bx")
        is_call = (cs_grp_call in groups) or mnemonic in ("call", "callq", "bl", "blr", "jal", "jalr")
        is_branch = (cs_grp_jump in groups) or (cs_grp_branch_rel in groups) or is_call or is_ret or mnemonic.startswith(("j", "b.", "cb", "tb"))

        regs_read = []
        regs_written = []
        try:
            rr, rw = insn.regs_access()
            regs_read = [insn.reg_name(r) for r in rr if insn.reg_name(r)]
            regs_written = [insn.reg_name(r) for r in rw if insn.reg_name(r)]
        except Exception:
            pass

        is_write = False
        is_read = False
        parsed_operands = []
        branch_imm_target = None
        indirect_branch = False

        ops = list(getattr(insn, "operands", []) or [])
        for op_idx, op in enumerate(ops):
            op_info = {"index": op_idx}
            op_acc = getattr(op, "access", 0)
            if op.type == capstone.CS_OP_REG:
                rname = insn.reg_name(op.reg)
                op_info["kind"] = "reg"
                op_info["reg"] = rname
                if (is_branch or is_call) and not is_ret:
                    indirect_branch = True
            elif op.type == capstone.CS_OP_IMM:
                op_info["kind"] = "imm"
                op_info["imm"] = hex(op.imm)
                if is_branch and not is_ret:
                    branch_imm_target = op.imm
            elif op.type == capstone.CS_OP_MEM:
                mem = op.mem
                base_n = insn.reg_name(mem.base) if getattr(mem, "base", 0) else ""
                idx_n = insn.reg_name(mem.index) if getattr(mem, "index", 0) else ""
                disp = getattr(mem, "disp", 0)
                op_info["kind"] = "mem"
                op_info["base"] = base_n
                op_info["index"] = idx_n
                op_info["disp"] = disp
                if (is_branch or is_call) and not is_ret:
                    indirect_branch = True

                if op_acc & cs_ac_write:
                    is_write = True
                    op_info["access"] = "write"
                elif op_acc & cs_ac_read:
                    is_read = True
                    op_info["access"] = "read"
                else:
                    # Fallback when arch backend doesn't populate op.access:
                    # ARM/ARM64/MIPS store mnemonics write mem; x86 dest operand (idx 0) writes mem unless cmp/test.
                    if mnemonic.startswith(("str", "stp", "stxr", "stlr", "sw", "sb", "sh", "sd", "stos", "push")):
                        is_write = True
                        op_info["access"] = "write"
                    elif mnemonic in ("cmp", "test", "tst", "teq"):
                        is_read = True
                        op_info["access"] = "read"
                    elif op_idx == 0 and arch in ("x86", "x86_64"):
                        is_write = True
                        op_info["access"] = "write"
                    else:
                        is_read = True
                        op_info["access"] = "read"
            parsed_operands.append(op_info)

        primitive_hint = ""
        if is_write:
            primitive_hint = "WRITE_WHAT_WHERE"
        elif is_read and any(o.get("kind") == "mem" and o.get("base") not in ("rsp", "rbp", "esp", "ebp", "sp", "x29") for o in parsed_operands):
            primitive_hint = "CONTROLLED_READ"
        elif indirect_branch:
            primitive_hint = "INDIRECT_CONTROL_FLOW"

        instructions.append({
            "address": hex(insn.address),
            "address_int": insn.address,
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "bytes": insn.bytes.hex(),
            "is_target": is_target,
            "is_branch": is_branch,
            "is_call": is_call,
            "is_ret": is_ret,
            "is_write": is_write,
            "is_read": is_read,
            "regs_read": regs_read,
            "regs_written": regs_written,
            "operands": parsed_operands,
            "branch_target": hex(branch_imm_target) if branch_imm_target is not None else "",
            "indirect_branch": indirect_branch,
            "primitive_hint": primitive_hint,
        })

    return instructions

def extract_branch_targets(instructions: list, target_addr: int) -> dict:
    """Finds branch target and fallthrough addresses around target_addr across x86/ARM/MIPS."""
    find_addr = None
    avoid_addrs = []

    for i, insn in enumerate(instructions):
        mn = insn["mnemonic"].lower()
        is_cond_or_jmp = insn.get("is_branch") and not insn.get("is_call") and not insn.get("is_ret")
        if not is_cond_or_jmp:
            continue
        jmp_target = None
        if insn.get("branch_target"):
            try:
                jmp_target = int(insn["branch_target"], 16)
            except Exception:
                jmp_target = None
        if jmp_target is None:
            for tok in reversed([t.strip() for t in insn["op_str"].split(",")]):
                if tok.startswith("0x"):
                    try:
                        jmp_target = int(tok, 16)
                        break
                    except Exception:
                        pass
        if jmp_target is None and mn.startswith("j"):
            target_str = insn["op_str"].strip()
            if target_str.startswith("0x"):
                try:
                    jmp_target = int(target_str, 16)
                except Exception:
                    pass
        if jmp_target is not None:
            fallthrough = instructions[i + 1]["address_int"] if i + 1 < len(instructions) else None
            if insn["is_target"] or not find_addr:
                find_addr = hex(jmp_target)
                if fallthrough and hex(fallthrough) not in avoid_addrs:
                    avoid_addrs.append(hex(fallthrough))

    return {
        "recommended_find_addr": find_addr or hex(target_addr),
        "recommended_avoid_addrs": avoid_addrs
    }

def main():
    parser = argparse.ArgumentParser(description="Autonomous Binary Disassembly & Fault Analyzer")
    parser.add_argument("--binary", required=True, help="Path to target executable")
    parser.add_argument("--address", default="", help="Optional target or crash address in hex (defaults to ELF/PE entry point)")
    parser.add_argument("--window", type=int, default=8, help="Instruction window count")
    parser.add_argument("--out-json", help="Optional output JSON path")

    args = parser.parse_args()

    if not os.path.isfile(args.binary):
        print(json.dumps({
            "status": "error",
            "binary": args.binary,
            "error": f"Target binary not found: {args.binary}",
        }, indent=2))
        sys.exit(1)

    meta = inspect_binary_metadata(args.binary)
    if args.address:
        try:
            target_addr = int(args.address, 16) if args.address.lower().startswith("0x") else int(args.address)
        except ValueError as exc:
            print(json.dumps({"status": "error", "binary": args.binary, "error": f"Invalid --address: {exc}"}, indent=2))
            sys.exit(2)
    else:
        entry_raw = meta.get("entry_point", "0x0")
        try:
            target_addr = int(entry_raw, 16) if isinstance(entry_raw, str) and entry_raw.lower().startswith("0x") else int(entry_raw or 0)
        except Exception:
            target_addr = 0
    try:
        insns = disassemble_with_capstone(args.binary, target_addr, args.window, raise_missing=True)
    except MissingDependencyError as exc:
        err_res = {
            "status": "error",
            "error_class": "sandbox_missing_dep",
            "missing_dependency": "capstone",
            "message": str(exc),
        }
        print(json.dumps(err_res, indent=2))
        sys.exit(3)
    branch_info = extract_branch_targets(insns, target_addr)

    result = {
        "status": "success",
        "binary": os.path.abspath(args.binary),
        "target_address": hex(target_addr),
        "binary_metadata": meta,
        "instructions_count": len(insns),
        "instructions": insns,
        "concolic_targets": branch_info
    }

    if args.out_json:
        out_p = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_p), exist_ok=True)
        with open(out_p, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
