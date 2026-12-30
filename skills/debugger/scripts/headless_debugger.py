#!/usr/bin/env python3
"""
headless_debugger.py - Automated Headless Debugger & Register Triage Engine
Orchestrates headless GDB/LLDB sessions, catches termination signals, dumps CPU state,
and evaluates register controllability and exploitability.
"""

import sys
import os
import subprocess
import shlex
import tempfile
import re
import json
import argparse

GDB_SCRIPT_CONTENT = """
set pagination off
set confirm off
set disassembly-flavor intel
handle SIGSEGV stop print
handle SIGBUS stop print
handle SIGILL stop print
handle SIGABRT stop print

run {args}

echo ---GDB_CRASH_INFO_START---\\n
info program
echo ---GDB_REGISTERS_START---\\n
info registers
echo ---GDB_DISASM_START---\\n
x/5i $pc
echo ---GDB_BT_START---\\n
backtrace 10
echo ---GDB_MAPS_START---\\n
info proc mappings
echo ---GDB_INFO_END---\\n
quit
"""

LLDB_SCRIPT_CONTENT = """
settings set target.run-args {args}
process handle -s true -p true SIGSEGV SIGBUS SIGILL SIGABRT
{launch_cmd}
thread backtrace
register read
disassemble --pc --count 5
image list
quit
"""


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _int_env(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _truncate_text(text: str, default_limit: int) -> str:
    lim = _int_env("ARTEX_TRUNCATE_LIMIT", default_limit)
    if lim <= 0:
        return text
    return text[:lim]


def _split_cli_args(args_str: str) -> list:
    if not args_str:
        return []
    tokens = shlex.split(args_str, posix=(os.name != "nt"))
    if os.name == "nt":
        cleaned = []
        for tok in tokens:
            if len(tok) >= 2 and ((tok[0] == '"' and tok[-1] == '"') or (tok[0] == "'" and tok[-1] == "'")):
                tok = tok[1:-1]
            cleaned.append(tok)
        return cleaned
    return tokens


def _find_cyclic_offset(hex_val: str) -> int:
    """Match 4/8-byte fault PC against De Bruijn cyclic pattern (detects arbitrary IP control beyond 0x41414141)."""
    if not hex_val or not hex_val.lower().startswith("0x"):
        return -1
    try:
        val = int(hex_val, 16)
        needle = val.to_bytes(8 if val > 0xFFFFFFFF else 4, "little", signed=False)
    except Exception:
        return -1
    max_len = _int_env("ARTEX_CYCLIC_MAX", 20280)
    if max_len <= 0:
        max_len = 20280
    buf = bytearray()
    for a in range(ord("A"), ord("Z") + 1):
        for b in range(ord("a"), ord("z") + 1):
            for c in range(ord("0"), ord("9") + 1):
                if len(buf) >= max_len:
                    break
                buf.extend([a, b, c])
            if len(buf) >= max_len:
                break
        if len(buf) >= max_len:
            break
    return buf.find(needle)

def _score_controllability(info: dict) -> dict:
    """Evaluate crash controllability (PC control via cyclic/hex, write-what-where, or corruption)."""
    pc_val = str(info.get("fault_pc", "0x0")).lower()
    regs = info.get("registers", {})
    if pc_val in ("0x0", "0x0000000000000000", "") and "lr" in regs:
        pc_val = str(regs["lr"]).lower()
    if pc_val in ("0x0", "0x0000000000000000", ""):
        for rname in ("rip", "eip", "pc"):
            if rname in regs:
                pc_val = str(regs[rname]).lower()
                break
    cyc_off = _find_cyclic_offset(pc_val)
    if cyc_off >= 0 or pc_val.startswith("0x41414141") or pc_val == "0x4141414141414141":
        info["cyclic_offset"] = cyc_off
        info["controllability"] = f"CRITICAL (Program Counter Controlled; cyclic_offset={cyc_off})"
        info["primitive_class"] = "CODE_EXECUTION"
    else:
        for reg_name, reg_v in regs.items():
            off = _find_cyclic_offset(str(reg_v))
            if off >= 0:
                info["cyclic_registers"] = info.get("cyclic_registers", {})
                info["cyclic_registers"][reg_name] = off
        if info.get("signal") in ("SIGSEGV", "SIGBUS", "SIGABRT", "SIGILL", "SIGFPE"):
            if pc_val in ("0x0", "0x0000000000000000", ""):
                info["controllability"] = "LOW (Null Pointer Dereference)"
                info["primitive_class"] = "MEMORY_CORRUPTION"
            else:
                fault_insn = (info["instructions"][0] if info.get("instructions") else "").lower().strip()
                # Check operand direction carefully: dst=[reg],src is WRITE; dst=reg,src=[reg] is READ
                if _is_memory_write_insn(fault_insn):
                    info["controllability"] = "HIGH (Potential Controlled Write-What-Where)"
                    info["primitive_class"] = "ARBITRARY_WRITE"
                elif _is_memory_read_insn(fault_insn):
                    info["controllability"] = "HIGH (Potential Controlled Memory Dereference / Arbitrary Read)"
                    info["primitive_class"] = "ARBITRARY_READ"
                else:
                    info["controllability"] = f"MEDIUM ({info['signal']} / Memory Corruption)"
                    info["primitive_class"] = "MEMORY_CORRUPTION"
    return info


def _strip_disasm_prefix(insn: str) -> str:
    """Strip GDB/LLDB/WinDbg address prefixes (e.g. '=> 0x401234 <main+12>:\\tmov ...') before parsing mnemonics."""
    s = (insn or "").strip()
    if s.startswith("=>") or s.startswith("->"):
        s = s[2:].strip()
    s = re.sub(r"^(?:0x)?[0-9a-fA-F]+(?:`[0-9a-fA-F]+)?(?:\s*<[^>]+>)?\s*:?\s*", "", s)
    return s.strip().lower()


_X86_RMW_WRITE_MNEMONICS = {
    "push", "xchg", "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b",
    "add", "sub", "adc", "sbb", "inc", "dec", "neg", "not",
    "and", "or", "xor", "shl", "shr", "sal", "sar", "rol", "ror", "rcl", "rcr",
    "bts", "btr", "btc",
}


def _is_memory_write_insn(insn: str) -> bool:
    s = _strip_disasm_prefix(insn)
    if not s:
        return False
    # ARM/ARM64 stores: str / stp / strb / strh / stxr; x86 string stores: stos* / movs*
    if s.startswith(("str", "stp", "stxr", "stlr", "stos", "movs")):
        return True
    parts = s.split(None, 1)
    if len(parts) < 2:
        return False
    mnemonic, ops = parts[0], parts[1]
    if mnemonic in _X86_RMW_WRITE_MNEMONICS or mnemonic.startswith("mov"):
        # Destination operand is first operand (Intel syntax) unless AT&T; in gdb/lldb Intel syntax dst has [...] before comma
        first_op = ops.split(",", 1)[0]
        if "[" in first_op or ("(" in first_op and not ops.startswith("$")):
            return True
    return False


def _is_memory_read_insn(insn: str) -> bool:
    s = _strip_disasm_prefix(insn)
    if not s or _is_memory_write_insn(s):
        return False
    if s.startswith(("ldr", "ldp", "ldxr")):
        return True
    parts = s.split(None, 1)
    if len(parts) < 2:
        return False
    ops = parts[1]
    return "," in ops and ("[" in ops.split(",", 1)[1] or "(" in ops.split(",", 1)[1])


def parse_lldb_output(output: str) -> dict:
    """Parse LLDB crash/register/backtrace output into normalized triage dict."""
    info = {
        "crashed": False,
        "signal": "NONE",
        "fault_pc": "0x0",
        "registers": {},
        "instructions": [],
        "backtrace": [],
        "controllability": "NONE",
        "primitive_class": "NONE",
    }
    sig_m = re.search(r"stop reason\s*=\s*signal\s+(SIG\w+)", output, re.IGNORECASE)
    if sig_m:
        info["crashed"] = True
        info["signal"] = sig_m.group(1).upper()
    elif "Process " in output and "stopped" in output:
        info["crashed"] = True
        info["signal"] = "SIGTRAP"

    for reg_m in re.finditer(r"^\s*([a-zA-Z0-9]{2,8})\s*=\s*(0x[0-9a-fA-F]+)", output, re.MULTILINE):
        rname = reg_m.group(1).lower()
        rval = reg_m.group(2)
        info["registers"][rname] = rval
        if rname in ("rip", "eip", "pc"):
            info["fault_pc"] = rval

    for frame_m in re.finditer(r"^\s*(?:\*\s*)?frame\s+#\d+:\s*(.+)$", output, re.MULTILINE):
        info["backtrace"].append(frame_m.group(1).strip())

    for insn_m in re.finditer(r"^\s*(?:->\s*)?0x[0-9a-fA-F]+\s+<[^>]+>:\s*(.+)$", output, re.MULTILINE):
        info["instructions"].append(insn_m.group(1).strip())

    if not info["crashed"] and not info["registers"]:
        info["raw_output"] = _truncate_text(output, 1000)
        return info
    return _score_controllability(info)


def _parse_cdb_output_legacy_removed():
    pass


def parse_gdb_output(output):
    info = {
        "crashed": False,
        "signal": "NONE",
        "fault_pc": "0x0",
        "registers": {},
        "instructions": [],
        "backtrace": [],
        "controllability": "NONE",
        "primitive_class": "NONE"
    }

    if "---CDB_OUTPUT---" in output:
        return parse_cdb_output(output)
    if "---GDB_CRASH_INFO_START---" not in output:
        # Check LLDB formatted or batch trace output before returning non-crash
        if "stop reason" in output or "General Purpose Registers:" in output or "---LLDB_REGISTERS_START---" in output or "frame #0:" in output:
            return parse_lldb_output(output)
        sig_generic = re.search(r"(?:received signal|Program terminated with signal)\s+(SIG[\w]+|[\w]+)", output, re.IGNORECASE)
        if sig_generic:
            info["crashed"] = True
            info["signal"] = sig_generic.group(1).upper()
            for r_line in output.splitlines():
                m = re.match(r"^\s*(r?[a-z]{2,4}|x\d+|w\d+|sp|lr|pc)\s+(0x[0-9a-fA-F]+)", r_line)
                if m:
                    info["registers"][m.group(1)] = m.group(2)
                    if m.group(1) in ("rip", "eip", "pc"):
                        info["fault_pc"] = m.group(2)
            return _score_controllability(info)
        if re.search(r"(?:exited with code|exited normally)", output, re.IGNORECASE):
            return info
        info["raw_output"] = _truncate_text(output, 1000)
        return info

    # Parse signal strictly; GDB emits ---GDB_CRASH_INFO_START--- even on normal exits.
    sig_match = re.search(r"(?:received signal|Program terminated with signal)\s+([\w]+)", output, re.IGNORECASE)
    normal_exit = bool(re.search(
        r"(?:exited normally|exited with code\s+\d+|The program being debugged is not being run)",
        output,
        re.IGNORECASE,
    ))
    if sig_match:
        info["crashed"] = True
        info["signal"] = sig_match.group(1).upper()
    elif normal_exit:
        return info
    else:
        info["raw_output"] = _truncate_text(output, 1000)
        return info

    # Parse registers
    reg_section = re.search(r"---GDB_REGISTERS_START---\s*(.*?)\s*---GDB_DISASM_START---", output, re.DOTALL)
    if reg_section:
        reg_lines = reg_section.group(1).splitlines()
        for r_line in reg_lines:
            parts = r_line.strip().split()
            if len(parts) >= 2:
                reg_name = parts[0]
                reg_val = parts[1]
                info["registers"][reg_name] = reg_val
                if reg_name in ["rip", "eip", "pc"]:
                    info["fault_pc"] = reg_val

    # Parse disassembly instructions
    disasm_section = re.search(r"---GDB_DISASM_START---\s*(.*?)\s*---GDB_BT_START---", output, re.DOTALL)
    if disasm_section:
        dis_lines = disasm_section.group(1).splitlines()
        for d in dis_lines:
            d_clean = d.strip()
            if d_clean:
                info["instructions"].append(d_clean)

    # Parse backtrace + proc mappings
    bt_section = re.search(r"---GDB_BT_START---\s*(.*?)\s*(?:---GDB_MAPS_START---|---GDB_INFO_END---)", output, re.DOTALL)
    if bt_section:
        bt_lines = bt_section.group(1).splitlines()
        for b in bt_lines:
            b_clean = b.strip()
            if b_clean:
                info["backtrace"].append(b_clean)

    return _score_controllability(info)

def find_gdb_binary() -> str:
    """Resolve GDB binary via environment, candidate paths, or system PATH."""
    import shutil
    candidates = [
        os.environ.get("GDB_PATH", ""),
        "gdb",
        "/usr/bin/gdb",
        "/usr/local/bin/gdb",
        r"C:\msys64\mingw64\bin\gdb.exe",
        r"C:\msys64\ucrt64\bin\gdb.exe",
        r"C:\TDM-GCC-64\bin\gdb.exe",
    ]
    for c in candidates:
        if not c:
            continue
        if os.path.isabs(c) and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
        found = shutil.which(c)
        if found:
            return found
    return "gdb"

def find_lldb_binary() -> str:
    """Resolve LLDB binary if GDB is unavailable."""
    import shutil
    for c in (os.environ.get("LLDB_PATH", ""), "lldb", "/usr/bin/lldb", "/usr/local/bin/lldb"):
        if c and shutil.which(c):
            return shutil.which(c)
    return ""


def find_cdb_binary() -> str:
    """Resolve Windows Console Debugger (cdb.exe) for PE binary crash triage."""
    import shutil
    candidates = [
        os.environ.get("CDB_PATH", ""),
        "cdb",
        "cdb.exe",
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe",
    ]
    for c in candidates:
        if not c:
            continue
        if os.path.isabs(c) and os.path.isfile(c):
            return c
        found = shutil.which(c)
        if found:
            return found
    return ""


def parse_cdb_output(output: str) -> dict:
    """Parse Windows cdb.exe / WinDbg crash output across 0xC0000005, 0xC0000409 (GS/stack buffer overrun), 0xC0000094, and register/backtrace traces."""
    info = {
        "crashed": False,
        "signal": "NONE",
        "fault_pc": "0x0",
        "registers": {},
        "instructions": [],
        "backtrace": [],
        "controllability": "NONE",
        "primitive_class": "NONE",
    }
    low = (output or "").lower()
    if "c0000005" in low or "access violation" in low:
        info["crashed"] = True
        info["signal"] = "SIGSEGV"
    elif "stack buffer overflow" in low or "c0000409" in low or "security check failure" in low:
        info["crashed"] = True
        info["signal"] = "SIGABRT"
    elif "integer divide-by-zero" in low or "c0000094" in low:
        info["crashed"] = True
        info["signal"] = "SIGFPE"
    elif "break instruction exception" in low or "c000001d" in low:
        info["crashed"] = True
        info["signal"] = "SIGILL"
    elif "exception_code" in low or "faulting_ip:" in low:
        info["crashed"] = True
        info["signal"] = "WIN_EXCEPTION"

    for reg, val in re.findall(r"\b(e[abcds][xip]|r[abcds][xip]|r\d{1,2}|eip|rip|esp|rsp|rbp|ebp)=([0-9a-fA-F`]+)", output or "", re.I):
        raw_hex = val.replace("`", "").strip()
        clean_v = "0x" + (raw_hex.lstrip("0").lower() or "0")
        rlow = reg.lower()
        info["registers"][rlow] = clean_v
        if rlow in ("rip", "eip"):
            info["fault_pc"] = clean_v

    for km in re.finditer(r"^\s*[0-9a-fA-F`]+\s+([0-9a-fA-F]+\s+[a-z][^\r\n]+)$", output or "", re.M):
        info["instructions"].append(km.group(1).strip())
    for line in (output or "").splitlines():
        ls = line.strip()
        if re.match(r"^(?:[0-9a-fA-F]{2}|[0-9a-fA-F`]+)\s+[0-9a-fA-F`]+\s+", ls) and ("!" in ls or ":" in ls):
            info["backtrace"].append(_truncate_text(ls, 160))

    if not info["crashed"]:
        return info
    av_kind = ""
    if "write access violation" in low:
        av_kind = "write"
    elif "read access violation" in low:
        av_kind = "read"
    scored = _score_controllability(info)
    if av_kind == "write" and scored.get("primitive_class") in ("MEMORY_CORRUPTION", "NONE"):
        scored["primitive_class"] = "ARBITRARY_WRITE"
        scored["controllability"] = "HIGH (WinDbg Write Access Violation 0xC0000005)"
    elif av_kind == "read" and scored.get("primitive_class") in ("MEMORY_CORRUPTION", "NONE"):
        scored["primitive_class"] = "ARBITRARY_READ"
        scored["controllability"] = "HIGH (WinDbg Read Access Violation 0xC0000005)"
    elif info["signal"] == "SIGABRT" and "c0000409" in low and scored.get("primitive_class") == "NONE":
        scored["primitive_class"] = "MEMORY_CORRUPTION"
    return scored


def _is_elf_binary(binary: str) -> bool:
    try:
        with open(binary, "rb") as bf:
            return bf.read(4) == b"\x7fELF"
    except Exception:
        return False


def _is_pe_binary(binary: str) -> bool:
    try:
        with open(binary, "rb") as bf:
            return bf.read(2) == b"MZ"
    except Exception:
        return False


def _is_pe_32bit(binary: str) -> bool:
    try:
        import struct as _struct
        with open(binary, "rb") as bf:
            hdr = bf.read(4096)
        if len(hdr) < 0x40 or hdr[:2] != b"MZ":
            return False
        pe_off = _struct.unpack_from("<I", hdr, 0x3C)[0]
        if pe_off + 6 <= len(hdr) and hdr[pe_off:pe_off+4] == b"PE\x00\x00":
            mach = _struct.unpack_from("<H", hdr, pe_off + 4)[0]
            return mach == 0x014C
    except Exception:
        return False
    return False


def _win_to_wsl_path(p: str) -> str:
    ap = os.path.abspath(p)
    if len(ap) >= 2 and ap[1] == ":":
        drv = ap[0].lower()
        rest = ap[2:].replace("\\", "/")
        return f"/mnt/{drv}{rest}"
    return ap.replace("\\", "/")


def _read_payload_for_argv(payload_file: str) -> str:
    """Read payload bytes for argv delivery, stripping NUL bytes that OS argv rejects."""
    if not payload_file or not os.path.isfile(payload_file):
        return ""
    lim = _int_env("ARTEX_TRUNCATE_LIMIT", 65536)
    with open(payload_file, "rb") as pf:
        raw = pf.read() if lim <= 0 else pf.read(lim)
    raw = raw.replace(b"\x00", b"")
    return raw.decode("utf-8", errors="surrogateescape")


def _build_debugger_target_args(extra_args: str, payload_file: str, input_mode: str, use_wsl: bool) -> tuple:
    """Build (gdb_args_str, argv_tokens, stdin_payload_path) for stdin, file, or argv delivery."""
    mode = (input_mode or "stdin").strip().lower()
    if mode not in ("stdin", "file", "argv"):
        raise ValueError(f"unsupported input_mode: {input_mode!r}")

    base_args = (extra_args or "").strip()
    base_tokens = _split_cli_args(base_args)
    if not payload_file:
        return base_args, base_tokens, ""

    if mode == "stdin":
        p_conv = _win_to_wsl_path(payload_file) if use_wsl else payload_file
        gdb_args = f"{base_args} < {shlex.quote(p_conv)}".strip()
        return gdb_args, base_tokens, payload_file

    if mode == "file":
        p_conv = _win_to_wsl_path(payload_file) if use_wsl else payload_file
        quoted_p = shlex.quote(p_conv)
        if "@@" in base_args:
            gdb_args = base_args.replace("@@", quoted_p)
            argv_tokens = [tok.replace("@@", p_conv) for tok in base_tokens]
        else:
            gdb_args = f"{base_args} {quoted_p}".strip()
            argv_tokens = base_tokens + [p_conv]
        return gdb_args, argv_tokens, ""

    # mode == "argv"
    arg_val = _read_payload_for_argv(payload_file)
    quoted_arg = shlex.quote(arg_val)
    if "@@" in base_args:
        gdb_args = base_args.replace("@@", quoted_arg)
        argv_tokens = [tok.replace("@@", arg_val) for tok in base_tokens]
    else:
        gdb_args = f"{base_args} {quoted_arg}".strip()
        argv_tokens = base_tokens + [arg_val]
    return gdb_args, argv_tokens, ""


def _format_lldb_run_args(tokens: list) -> str:
    escaped = []
    for tok in tokens:
        safe = tok.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
        escaped.append(f'"{safe}"')
    return " ".join(escaped)


def run_headless_gdb(binary, payload_file="", extra_args="", input_mode="stdin"):
    if any(c in (extra_args or "") for c in ("\r", "\n", "\x00")) or any(c in (payload_file or "") for c in ("\r", "\n", "\x00")):
        raise ValueError("invalid control characters in GDB arguments or payload path")

    mode = (input_mode or "stdin").strip().lower()
    if mode not in ("stdin", "file", "argv"):
        raise ValueError(f"unsupported input_mode: {input_mode!r}")

    import shutil
    # On Windows hosts, dispatch Linux ELF targets to WSL2 GDB/LLDB before MinGW gdb.exe shadows them
    if os.name == "nt" and _is_elf_binary(binary) and shutil.which("wsl"):
        wsl_args, wsl_tokens, wsl_stdin_file = _build_debugger_target_args(extra_args, payload_file, mode, use_wsl=True)
        script = GDB_SCRIPT_CONTENT.replace("{args}", wsl_args)
        with tempfile.NamedTemporaryFile(mode="w", suffix=".gdb", encoding="utf-8", delete=False) as wf:
            wsl_script_path = wf.name
            wf.write(script)
        try:
            cmd = [
                "wsl", "-e", "gdb", "--nx", "--batch",
                "-x", _win_to_wsl_path(wsl_script_path),
                "--args", _win_to_wsl_path(binary),
            ]
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(20.0),
            )
            out_combined = (res.stdout or "") + "\n" + (res.stderr or "")
            if out_combined.strip() and "---GDB_CRASH_INFO_START---" in out_combined:
                return out_combined
        except subprocess.TimeoutExpired:
            return "DEBUGGER_TIMEOUT"
        except Exception:
            pass
        finally:
            if os.path.exists(wsl_script_path):
                os.remove(wsl_script_path)

        # WSL fallback to lldb when gdb is unavailable in WSL
        wsl_payload = _win_to_wsl_path(wsl_stdin_file) if wsl_stdin_file and os.path.isfile(wsl_stdin_file) else ""
        launch_cmd = f'process launch -i "{wsl_payload.replace(chr(34), chr(92) + chr(34))}"' if wsl_payload else "run"
        lscript = LLDB_SCRIPT_CONTENT.replace("{args}", _format_lldb_run_args(wsl_tokens)).replace("{launch_cmd}", launch_cmd)
        with tempfile.NamedTemporaryFile(mode="w", suffix=".lldb", encoding="utf-8", delete=False) as lwf:
            wsl_lldb_path = lwf.name
            lwf.write(lscript)
        try:
            cmd = [
                "wsl", "-e", "lldb", "--batch",
                "-s", _win_to_wsl_path(wsl_lldb_path),
                _win_to_wsl_path(binary),
            ]
            res = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(20.0),
            )
            out_combined = (res.stdout or "") + "\n" + (res.stderr or "")
            if out_combined.strip() and ("stop reason" in out_combined or "frame #0:" in out_combined or "Process " in out_combined):
                return out_combined
        except subprocess.TimeoutExpired:
            return "DEBUGGER_TIMEOUT"
        except Exception:
            pass
        finally:
            if os.path.exists(wsl_lldb_path):
                os.remove(wsl_lldb_path)

    args_str, argv_tokens, stdin_payload = _build_debugger_target_args(extra_args, payload_file, mode, use_wsl=False)

    gdb_bin = find_gdb_binary()
    if shutil.which(gdb_bin) or os.path.isfile(gdb_bin):
        script = GDB_SCRIPT_CONTENT.replace("{args}", args_str)
        with tempfile.NamedTemporaryFile(mode="w", suffix=".gdb", encoding="utf-8", delete=False) as f:
            gdb_script_path = f.name
            f.write(script)
        cmd = [gdb_bin, "--nx", "--batch", "-x", gdb_script_path, "--args", binary]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(15.0),
            )
            return (res.stdout or "") + "\n" + (res.stderr or "")
        except subprocess.TimeoutExpired:
            return "DEBUGGER_TIMEOUT"
        except FileNotFoundError:
            pass
        finally:
            if os.path.exists(gdb_script_path):
                os.remove(gdb_script_path)

    lldb_bin = find_lldb_binary()
    if lldb_bin:
        escaped_payload = stdin_payload.replace("\\", "\\\\").replace('"', '\\"') if stdin_payload else ""
        launch_cmd = f'process launch -i "{escaped_payload}"' if stdin_payload and os.path.isfile(stdin_payload) else "run"
        lscript = LLDB_SCRIPT_CONTENT.replace("{args}", _format_lldb_run_args(argv_tokens)).replace("{launch_cmd}", launch_cmd)
        with tempfile.NamedTemporaryFile(mode="w", suffix=".lldb", encoding="utf-8", delete=False) as lf:
            lldb_script_path = lf.name
            lf.write(lscript)
        try:
            res = subprocess.run(
                [lldb_bin, "--batch", "-s", lldb_script_path, binary],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(15.0),
            )
            return (res.stdout or "") + "\n" + (res.stderr or "")
        except subprocess.TimeoutExpired:
            return "DEBUGGER_TIMEOUT"
        except Exception:
            pass
        finally:
            if os.path.exists(lldb_script_path):
                os.remove(lldb_script_path)

    if os.name == "nt" and (_is_pe_binary(binary) or binary.lower().endswith((".exe", ".dll"))):
        cdb_bin = find_cdb_binary()
        if cdb_bin:
            stdin_f = open(stdin_payload, "rb") if stdin_payload and os.path.isfile(stdin_payload) else None
            try:
                pc_reg = "@eip" if _is_pe_32bit(binary) else "@rip"
                cmd = [cdb_bin, "-g", "-c", f"r;u {pc_reg} L5;k;!analyze -v;q", binary]
                if argv_tokens:
                    cmd.extend(argv_tokens)
                res = subprocess.run(
                    cmd,
                    stdin=stdin_f,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=_scaled_timeout(15.0),
                )
                return "---CDB_OUTPUT---\n" + (res.stdout or "") + "\n" + (res.stderr or "")
            except subprocess.TimeoutExpired:
                return "DEBUGGER_TIMEOUT"
            except Exception:
                pass
            finally:
                if stdin_f:
                    stdin_f.close()

    return "GDB_NOT_FOUND"

def main():
    parser = argparse.ArgumentParser(description="Autonomous Headless Debugger & Register Triage")
    parser.add_argument("--binary", required=True, help="Target binary path")
    parser.add_argument("--payload", default="", help="Crashing payload input file")
    parser.add_argument("--args", default="", help="Additional command line arguments")
    parser.add_argument("--input-mode", default="stdin", choices=["stdin", "file", "argv"], help="Payload delivery mode (stdin, file, argv)")
    parser.add_argument("--raw-trace", help="Optional raw GDB output file to parse directly")

    args = parser.parse_args()

    if args.raw_trace and os.path.isfile(args.raw_trace):
        with open(args.raw_trace, "r", encoding="utf-8", errors="replace") as f:
            raw_output = f.read()
    else:
        raw_output = run_headless_gdb(args.binary, payload_file=args.payload, extra_args=args.args, input_mode=args.input_mode)

    if raw_output == "GDB_NOT_FOUND":
        result = {
            "status": "warning",
            "input_mode": args.input_mode,
            "message": "gdb binary not present on host PATH; structured parser initialized and ready for GDB trace dumps.",
            "triage": {
                "crashed": False,
                "controllability": "UNKNOWN",
                "primitive_class": "NONE"
            }
        }
    else:
        if "---CDB_OUTPUT---" in raw_output or "Access violation - code c0000005" in raw_output:
            triage = parse_cdb_output(raw_output)
        else:
            triage = parse_gdb_output(raw_output)
        result = {
            "status": "success",
            "input_mode": args.input_mode,
            "triage": triage
        }

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
