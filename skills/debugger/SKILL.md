---
name: debugger
description: Automated headless debugger (GDB/LLDB) execution and crash state triage engine. Extracts CPU registers, disassembly, call stack unwinding, and exploitability controllability scoring.
---

# Headless Debugger & Register State Triage Subsystem

Automated binary inspection and crash triage engine designed to inspect memory corruption, register controllability, and execution state without human intervention.

## Capabilities

1. **Headless GDB & LLDB Execution (`scripts/headless_debugger.py`)**:
   - Executes crashing payloads against native binaries under debugger control.
   - Catches termination signals (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGABRT`).
   - Extracts complete CPU register frames (`$pc`, `$sp`, `rax`, `rdi`, `rsi`, `rdx`, `rcx`).
   - Dumps disassembling instructions around the faulting program counter.
   - Determines payload byte patterns in registers to compute controllability.
   - Emits structured JSON and registers typed Primitives into the exploit graph.
