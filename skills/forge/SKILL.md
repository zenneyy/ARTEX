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

2. **Standalone PoV Synthesizer (`scripts/pov_builder.py`)**:
   - Assembles verified exploitation primitives into self-contained executable Python test cases.
   - Enforces the standard CRS oracle contract: Exits with `0` on successful vulnerability exploitation, exits with `1` on failure or mitigation.
