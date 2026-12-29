---
name: fuzz-brain
description: AI-driven autonomous fuzz harness synthesis, coverage-guided mutation, and AddressSanitizer (ASan) crash triage engine modeled after DARPA AIxCC Cyber Reasoning Systems.
tags:
  cwe: [CWE-119, CWE-787, CWE-125, CWE-416, CWE-190]
  attack: [T1203, T1499]
  class: [fuzzing, libfuzzer, asan, ubsan, crash-triage, crs]
---

# Fuzzing Brain (Cyber Reasoning System Fuzzing Engine)

Autonomous neuro-symbolic fuzzing subsystem designed for automated zero-day discovery, harness generation, and sanitizer-backed crash triage.

## Capabilities

1. **Automated Fuzz Harness Synthesis (`scripts/harness_generator.py`)**:
   - Parses target function prototypes and dangerous sinks.
   - Emits standardized `LLVMFuzzerTestOneInput` drivers.
   - Outputs compilation recipes with AddressSanitizer and UndefinedBehaviorSanitizer (`-fsanitize=fuzzer,address,undefined`).

2. **Semantic Corpus & Protocol Dictionary Generation (`scripts/corpus_forge.py`)**:
   - Synthesizes format-aware initial seeds (JSON, TLV, headers, ELF, binary protocols).
   - Generates token dictionaries (`.dict`) to guide fuzzer mutations across comparison checks.

3. **Sanitizer Telemetry & Crash Root-Cause Extraction (`scripts/crash_triage.py`)**:
   - Ingests ASan/UBSan crash dumps.
   - Extracts crash type, faulting memory address, instruction pointer, and allocation/free traces.
   - Emits a standalone reproduction test case (Proof of Vulnerability).
   - Maps crash into a typed exploitation `Primitive` for graph chaining.
