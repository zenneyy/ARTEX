---
name: forge
description: Automated Exploit Generation (AEG) and Proof-of-Vulnerability (PoV) synthesis engine. Scans ROP gadgets, solves cyclic buffer offsets, filters bad characters, and packages standalone executable PoVs.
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
