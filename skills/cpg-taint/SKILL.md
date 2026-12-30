---
name: cpg-taint
description: Whole-Program Static Code Property Graph (CPG) construction, interprocedural call-graph resolution, semantic AST slicing, and source-to-sink taint reachability analysis.
tags:
  cwe: [CWE-89, CWE-78, CWE-120, CWE-787, CWE-416, CWE-134]
  attack: [T1190, T1203]
  class: [cpg, static-analysis, taint, call-graph, ast]
---

# Skill: cpg-taint

## Purpose
The `cpg-taint` skill provides Whole-Program Static Code Property Graph (CPG) construction, interprocedural call-graph resolution, and source-to-sink taint reachability analysis across multi-file repositories.

## Capabilities
1. **Whole-Program Call Graph Builder (`cpg_graph_builder.py`)**:
   - Parses multi-file C/C++/Python/Go codebases.
   - Constructs a global directed Call Graph $G = (V, E)$ using `networkx.DiGraph`.
   - Maps caller arguments to callee parameters across translation units.
2. **Interprocedural Taint Matrix (`interprocedural_taint.py`)**:
   - Multi-pass forward and backward taint propagation.
   - Traces dataflow cross-translation-unit from external sources (`recv`, `read`, `argv`, public API inputs) into critical sinks (`memcpy`, `strcpy`, `free`, `system`, format strings, and integer-overflowed `malloc`).
   - Field-sensitive tracking (`ctx->buffer` vs `ctx->len`) and boundary check sanitizer detection.
3. **Taint Candidate Ranker & Slicer (`taint_candidate_ranker.py`)**:
   - Slices the exact call chain from entrypoint to sink.
   - Extracts branch conditions along the path for SMT solving.
   - Computes exploitability confidence score (0 to 100).
4. **Live ARTEX CRS Pipeline & Tooling (`agent/tools_cpg.go` + Closed-Loop Downstream)**:
   - **Whole-Program CPG & Taint**: `cpg_build_whole_program_graph` (preserving `compile_commands.json` `-I`/`-D` flags) -> `cpg_find_interprocedural_taint` (exporting PIE-rebased `target_sinks.json` on `CRSRuntime`) -> `cpg_scan_taint_paths` / `cpg_extract_semantic_slice` / `cpg_generate_vulnerability_hypotheses` / `cpg_analyze_root_cause` (multi-file backward slicing for crash triage).
   - **Downstream Directed Hybrid CRS**: Feeds extracted entrypoints and `target_sinks.json` directly into `forge_concolic_solve_path` (`--target-sinks --coverage-bitmap`), `build_synthesize_viable_harness` -> `fuzz_build_sanitizer_matrix` -> `fuzz_start_daemon` -> `debugger_triage_binary` -> `forge_find_gadgets` / `forge_model_heap_layout` / `forge_solve_constraints` / `forge_synthesize_pov` -> `sandbox_verify_deterministic_pov` (10x) -> `forge_verify_chain_pov` + `remediation_synthesize_patch` / `remediation_verify_dual_criteria`.
   - **Automatic Graph Registration**: Persists unmitigated taint paths as typed primitives in `task_primitives` (`PrimitiveGraph`) for kill-chain BFS and variant hunting.

## `ExploitationMode` Depth & Scope Policy
- **`dry_run`**: Read-only CPG construction, interprocedural taint recall, hypothesis ranking, and semantic slicing; no active PoV execution or state modification.
- **`non_destructive`**: Full static-to-dynamic verification including harness compilation, sanitizer fuzzing, concolic path solving, 10x deterministic PoV verification (`sandbox_verify_deterministic_pov`), and dual-criteria remediation verification.
- **`maximum_destructive`**: Full authorized exploit layout / multi-gadget ROP synthesis, multi-hop primitive chaining (`forge_verify_chain_pov` / `post_exploit_handoff`), and post-exploitation proof strictly within `task_scope`.
