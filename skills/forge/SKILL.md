---
name: forge
description: Automated Exploit Generation (AEG) and Proof-of-Vulnerability (PoV) synthesis engine. Scans ROP gadgets, solves cyclic buffer offsets, filters bad characters, and packages standalone executable PoVs.
tags:
  cwe: [CWE-119, CWE-787, CWE-121, CWE-122, CWE-416]
  attack: [T1203, T1587.001]
  class: [aeg, rop, pov, exploit-forge, binary]
---

# Exploit Forge & PoV Synthesizer Subsystem

Automated Exploit Generation engine designed to synthesize working proofs of vulnerability, discover ROP gadgets, solve memory layout constraints, and package standalone verification scripts.

## Capabilities

1. **ROP Gadget & Offset Finder (`scripts/rop_forge.py`)**:
   - Generates and solves De Bruijn cyclic patterns to determine exact EIP/RIP overwrite offsets.
   - Disassembles binary sections to find essential ROP gadgets (`pop rdi`, `pop rsi`, `pop rdx`, `syscall`, `ret`).
   - Solves bad-character filter constraints.

2. **Standalone & Multi-Gadget PoV Synthesizer (`scripts/pov_builder.py`, `scripts/exploit_synth.py`)**:
   - Assembles verified exploitation primitives (`ARG1_CONTROL`, `WRITE_WHAT_WHERE`, `STACK_PIVOT`, `SYSCALL`, heap overflow layouts) into self-contained executable Python/binary PoVs across `stdin`, `argv`, `file`, `env`, TCP, UDP (`SOCK_DGRAM`), and `jni` channels.
   - Enforces strict oracle evaluation and 10x deterministic verification (`sandbox_verify_deterministic_pov`) before minting `povverify:` cryptographic markers.

## Live ARTEX CRS Pipeline & Tooling
- **Upstream Inputs**: Receives PIE-rebased `target_sinks.json` from `cpg_find_interprocedural_taint`, coverage frontier blocks from `fuzz_get_coverage_bitmap`, and crash clusters + register/root-cause context from `debugger_triage_binary` & `cpg_analyze_root_cause` (supplemented by `hexstrike_binary_forensics`).
- **Constraint Solving & Layout Forge**: `forge_concolic_solve_path` (angr CFG-distance + SimProcedures) -> `forge_dissect_binary_crash` -> `forge_find_gadgets` -> `forge_model_heap_layout` -> `forge_solve_constraints` -> `forge_synthesize_exploit_layout` -> `forge_synthesize_pov`.
- **Verification, Chaining & Remediation**: `sandbox_verify_deterministic_pov` (10x jittered check) / `sandbox_verify_pov` -> `record_primitive` -> `blackboard_promote_chain` / `forge_verify_chain_pov` / `post_exploit_handoff` -> `remediation_synthesize_patch` -> `remediation_verify_dual_criteria`.

## `ExploitationMode` Depth & Scope Policy
- **`dry_run`**: Read-only gadget discovery (`forge_find_gadgets`), binary mitigations (`hexstrike_binary_forensics`), and offset/heap constraint modeling without active target state mutation.
- **`non_destructive`**: Complete PoV synthesis, 10x sandboxed deterministic crash/oracle verification, non-destructive multi-hop `forge_verify_chain_pov`, and dual-criteria remediation validation.
- **`maximum_destructive`**: Full authorized multi-gadget ROP/heap exploitation, cross-plane privilege escalation, and `post_exploit_handoff` chaining strictly inside `task_scope`.
