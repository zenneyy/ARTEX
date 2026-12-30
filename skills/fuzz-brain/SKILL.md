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
   - Ingests ASan/UBSan/MSan/TSan crash dumps via `fuzz_normalize_trace`, `fuzz_dedup_crashes`, `fuzz_triage_crash`, `debugger_triage_binary`, and `cpg_analyze_root_cause`.
   - Extracts crash type, faulting memory address, instruction pointer, controllability, and allocation/free traces, mapping each unique cluster into a typed exploitation `Primitive` for kill-chain BFS.

## Live ARTEX CRS Pipeline & Tooling
- **Build & Harness Synthesis**: `build_ingest_project` -> `build_extract_api_signatures` -> `build_compile_instrumented` / `build_synthesize_viable_harness` (dual LibFuzzer + CMPLog telemetry build) or `fuzz_generate_harness` / `java_synthesize_jazzer_harness` -> `java_run_fuzzer`.
- **Directed Hybrid Fuzzing & Plateau Escape**: `fuzz_build_sanitizer_matrix` -> `fuzz_extract_dictionary` / `fuzz_generate_grammar_corpus` -> `fuzz_start_daemon` / `fuzz_start_protocol_daemon`; inspect `fuzz_get_coverage_bitmap`, break magic-byte plateaus with `fuzz_cmp_mutate` and `forge_concolic_solve_path` (`--target-sinks --coverage-bitmap`), and feed solved seeds via `fuzz_inject_seed`.
- **Triage -> Exploit Forge -> Remediation**: `fuzz_get_unique_crashes` -> `debugger_triage_binary` -> `cpg_analyze_root_cause` -> `forge_dissect_binary_crash` -> `forge_synthesize_pov` -> `sandbox_verify_deterministic_pov` (10x) -> `forge_verify_chain_pov` -> `remediation_synthesize_patch` -> `remediation_differential_fuzz` -> `remediation_verify_dual_criteria`.

## `ExploitationMode` Depth & Scope Policy
- **`dry_run`**: Read-only build manifest inspection, dictionary/corpus preparation, and static binary forensics (`hexstrike_binary_forensics`); no live daemon execution against external targets.
- **`non_destructive`**: Full sandboxed sanitizer-matrix fuzzing, concolic seed injection, crash deduplication, 10x deterministic PoV verification, and dual-criteria remediation checks within `task_scope`.
- **`maximum_destructive`**: Full authorized exploit synthesis, multi-gadget ROP/heap layout construction, and cross-primitive kill-chain verification (`forge_verify_chain_pov` / `post_exploit_handoff`) within `task_scope`.
