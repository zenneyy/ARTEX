---
name: debugger
description: Automated headless debugger (GDB/LLDB/CDB) execution and crash state triage engine. Extracts CPU registers, disassembly, call stack unwinding, and exploitability controllability scoring.
tags:
  cwe: [CWE-119, CWE-787, CWE-125, CWE-416, CWE-476]
  attack: [T1203, T1499]
  class: [debugger, gdb, lldb, cdb, crash-triage, exploitability]
---

# Headless Debugger & Register State Triage Subsystem

Automated binary inspection and crash triage engine designed to inspect memory corruption, register controllability, and execution state without human intervention.

## Capabilities

1. **Headless GDB, LLDB & Windows CDB Execution (`scripts/headless_debugger.py`, Go tool `debugger_triage_binary`)**:
   - Executes crashing payloads against native binaries under GDB, LLDB, or Windows `cdb.exe` debugger control.
   - Catches fatal termination signals (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGABRT`, Windows access violations) while distinguishing clean exits (`signal == "NONE"`).
   - Extracts complete CPU register frames (`$pc`, `$sp`, `rax`, `rdi`, `rsi`, `rdx`, `rcx`).
   - Dumps disassembling instructions around the faulting program counter and analyzes x86/x64 write/RMW instructions.
   - Determines payload byte patterns in registers to compute controllability.
   - Emits structured JSON via `debugger_triage_binary` (`agent/tools_debugger.go`) and registers typed Primitives into the exploit graph.
