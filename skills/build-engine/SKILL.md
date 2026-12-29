---
name: build-engine
description: Automated build-system ingestion, compiler instrumentation wrapping, AST header type extraction, and libFuzzer/Jazzer harness synthesis.
tags:
  cwe: [CWE-119, CWE-120, CWE-787, CWE-416, CWE-94]
  attack: [T1190, T1203]
  class: [build, compiler, fuzzer, instrumentation, jazzer]
---

# Skill: build-engine

## Purpose
The `build-engine` skill provides automated build-system ingestion, compilation database generation, compiler instrumentation wrapping, AST header type extraction, autonomous libFuzzer (C/C++) and Jazzer (Java/JVM) harness synthesis, repair loops, viability checks, and differential patch benchmarking.

## Capabilities
1. **Build System Ingestion (`scripts/build_interceptor.py`, `scripts/java_build_interceptor.py`)**:
   - Detects CMake, GNU Autotools, GNU Make, Meson, raw C/C++ source trees (`build_interceptor.py`), and Maven/Gradle/Java projects (`java_build_interceptor.py`).
   - Generates `compile_commands.json` compilation databases and resolves classpath/dependencies.
   - Parses global include paths (`-I`), preprocessor definitions (`-D`), source files, and library targets (`.a`, `.so`).
2. **Compiler Instrumentation Wrapper (`scripts/compiler_wrapper.py`, `artex-cc`, `artex-cxx`)**:
   - Intercepts compiler invocations during builds (`CC`/`CXX`).
   - Automatically injects sanitizers (`-fsanitize=fuzzer-no-link,address,undefined`), debug symbols (`-g -fno-omit-frame-pointer -O1`), and coverage instrumentation passes.
   - Emits an instrumented object catalog and static/shared library archives.
3. **AST Header & API Signature Extractor (`scripts/type_extractor.py`, `scripts/entrypoint_analyzer.py`)**:
   - Extracts exported function names, return types, and parameter types from public header files.
   - Classifies arguments into semantic categories (`BUFFER_DATA`, `BUFFER_SIZE`, `STRING_PARAM`, `SCALAR_NUMERIC`, `CONTEXT_HANDLE`).
   - Detects lifecycle management pairs (`init`/`create` paired with `free`/`destroy`/`cleanup`).
4. **Autonomous Harness Synthesizer, Repair Loop & Viability Gate (`scripts/auto_harness_synth.py`, `scripts/harness_compiler_loop.py`, `scripts/harness_viability_verifier.py`, `scripts/patch_benchmark_gate.py`)**:
   - Synthesizes `LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)` wrappers and Jazzer fuzz targets with `ArtexSecurityHooks`.
   - Runs compiler error-repair loops (`harness_compiler_loop.py`), viability execution checks (`harness_viability_verifier.py`), and patch regression/performance gates (`patch_benchmark_gate.py`).
5. **Go CRS Tools (`agent/tools_build.go`)**:
   - `build_ingest_project`, `build_compile_instrumented`, `build_extract_api_signatures`, `build_synthesize_harness`, `build_synthesize_viable_harness`, `java_build_project`, `java_synthesize_jazzer_harness`, `java_run_fuzzer`.
