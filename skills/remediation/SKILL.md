---
name: remediation
description: Automated dual-criteria vulnerability repair, copy-on-write transactional Virtual File System (VFS), revertible multi-hunk patch synthesis, and cross-binary differential patch fuzzing.
tags:
  cwe: [CWE-119, CWE-787, CWE-190, CWE-476, CWE-416]
  attack: [T1190, T1203]
  class: [remediation, patching, vfs, diff-engine, differential-fuzzing]
---

# Skill: remediation

## Purpose
The `remediation` skill provides automated, dual-criteria vulnerability patch synthesis, copy-on-write transactional Virtual File System (VFS) staging, multi-file unified diff application and reversal, and cross-binary differential patch fuzzing for the ARTEX Cyber Reasoning System (CRS).

## Capabilities
1. **Multi-Hunk Patch Synthesis (`patch_synthesizer.py`)**:
   - Synthesizes robust, minimal AST-guided unified diff patches (`@@ -l,s +l,s @@`).
   - Implements bounded clamping, null-guards, integer range checks, and pointer validation.
2. **Transactional VFS Patch Engine (`vfs_patch_engine.py`)**:
   - In-memory shadow workspace with zero disk contamination until dual criteria are verified.
   - Programmatic reverse patch generation (`GenerateReversePatch`) for instant rollback.
   - Fuzzy context line matching ($\pm 3$ lines drift tolerance).
3. **Differential Patch Fuzzing (`remediation/differential_fuzz.go`)**:
   - Simultaneous execution of unpatched and patched binaries under identical mutated inputs.
   - Validates Criterion 1 (PoV neutralized) and Criterion 2 (zero regressions on functional suite).
