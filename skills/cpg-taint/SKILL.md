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
4. **CRS Integration (`agent/tools_cpg.go`)**:
   - Exposes `cpg_build_whole_program_graph` and `cpg_find_interprocedural_taint`.
   - Automatically writes unmitigated vulnerabilities into `task_primitives` in PostgreSQL.
   - Feeds entrypoint functions and parameters directly into Phase 7's `build_synthesize_harness`.
