#!/usr/bin/env python3
"""
headless_debugger.py - Automated Headless Debugger & Register Triage Engine
Orchestrates headless GDB/LLDB sessions, catches termination signals, dumps CPU state,
and evaluates register controllability and exploitability.
"""

import sys
import os
import subprocess
import re
import json
import argparse

GDB_SCRIPT_CONTENT = """
set pagination off
set confirm off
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
echo ---GDB_INFO_END---\\n
quit
"""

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

    if "---GDB_CRASH_INFO_START---" not in output:
        # Process may have exited normally
        if "exited with code" in output or "exited normally" in output:
            return info
        info["raw_output"] = output[:1000]
        return info

    info["crashed"] = True

    # Parse signal
    sig_match = re.search(r"received signal ([\w]+),", output)
    if sig_match:
        info["signal"] = sig_match.group(1)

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

    # Parse backtrace
    bt_section = re.search(r"---GDB_BT_START---\s*(.*?)\s*---GDB_INFO_END---", output, re.DOTALL)
    if bt_section:
        bt_lines = bt_section.group(1).splitlines()
        for b in bt_lines:
            b_clean = b.strip()
            if b_clean:
                info["backtrace"].append(b_clean)

    # Controllability Scoring
    pc_val = info["fault_pc"].lower()
    if pc_val.startswith("0x41414141") or pc_val == "0x4141414141414141":
        info["controllability"] = "CRITICAL (Program Counter Controlled - PC Overwrite)"
        info["primitive_class"] = "CODE_EXECUTION"
    elif info["signal"] == "SIGSEGV":
        if pc_val in ["0x0", "0x0000000000000000"]:
            info["controllability"] = "LOW (Null Pointer Dereference)"
            info["primitive_class"] = "MEMORY_CORRUPTION"
        else:
            # Check faulting instruction for write semantics
            fault_insn = info["instructions"][0] if len(info["instructions"]) > 0 else ""
            if "mov" in fault_insn and "[" in fault_insn:
                info["controllability"] = "HIGH (Potential Controlled Write-What-Where)"
                info["primitive_class"] = "ARBITRARY_WRITE"
            else:
                info["controllability"] = "MEDIUM (Segmentation Fault / Memory Corruption)"
                info["primitive_class"] = "MEMORY_CORRUPTION"

    return info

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

def run_headless_gdb(binary, payload_file="", extra_args=""):
    gdb_script_path = "gdb_run.tmp"
    args_str = extra_args
    if payload_file:
        args_str += f" < {payload_file}"

    script = GDB_SCRIPT_CONTENT.format(args=args_str)
    with open(gdb_script_path, "w", encoding="utf-8") as f:
        f.write(script)

    gdb_bin = find_gdb_binary()
    cmd = [gdb_bin, "--nx", "--batch", "-x", gdb_script_path, "--args", binary]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        output = res.stdout + "\n" + res.stderr
    except FileNotFoundError:
        # GDB not installed in environment, return fallback mock/simulated triage
        output = "GDB_NOT_FOUND"
    except subprocess.TimeoutExpired:
        output = "DEBUGGER_TIMEOUT"
    finally:
        if os.path.exists(gdb_script_path):
            os.remove(gdb_script_path)

    return output

def main():
    parser = argparse.ArgumentParser(description="Autonomous Headless Debugger & Register Triage")
    parser.add_argument("--binary", required=True, help="Target binary path")
    parser.add_argument("--payload", default="", help="Crashing payload input file")
    parser.add_argument("--args", default="", help="Additional command line arguments")
    parser.add_argument("--raw-trace", help="Optional raw GDB output file to parse directly")

    args = parser.parse_args()

    if args.raw_trace and os.path.isfile(args.raw_trace):
        with open(args.raw_trace, "r", encoding="utf-8", errors="replace") as f:
            raw_output = f.read()
    else:
        raw_output = run_headless_gdb(args.binary, payload_file=args.payload, extra_args=args.args)

    if raw_output == "GDB_NOT_FOUND":
        result = {
            "status": "warning",
            "message": "gdb binary not present on host PATH; structured parser initialized and ready for GDB trace dumps.",
            "triage": {
                "crashed": False,
                "controllability": "UNKNOWN",
                "primitive_class": "NONE"
            }
        }
    else:
        triage = parse_gdb_output(raw_output)
        result = {
            "status": "success",
            "triage": triage
        }

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
