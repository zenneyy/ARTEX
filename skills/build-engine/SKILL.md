---
name: build-engine
description: Automated build-system ingestion, compiler instrumentation wrapping, AST header type extraction, and libFuzzer/Jazzer harness synthesis.
tags:
  class: [build, compiler, fuzzer, instrumentation]
---

# Skill: build-engine

## Purpose
The `build-engine` skill provides automated build-system ingestion, compilation database generation, compiler instrumentation wrapping, AST header type extraction, and automated libFuzzer harness synthesis and linking for arbitrary C/C++ software projects.

## Capabilities
1. **Build System Ingestion (`build_interceptor.py`)**:
   - Detects CMake, GNU Autotools, GNU Make, Meson, or raw C/C++ source trees.
   - Generates `compile_commands.json` compilation databases.
   - Parses global include paths (`-I`), preprocessor definitions (`-D`), source files, and library targets (`.a`, `.so`).
2. **Compiler Instrumentation Wrapper (`compiler_wrapper.py`)**:
   - Intercepts compiler invocations during builds (`CC`/`CXX`).
   - Automatically injects sanitizers (`-fsanitize=fuzzer-no-link,address,undefined`), debug symbols (`-g -fno-omit-frame-pointer -O1`), and coverage instrumentation passes.
   - Emits an instrumented object catalog and static/shared library archives.
3. **AST Header & API Signature Extractor (`type_extractor.py`)**:
   - Extracts exported function names, return types, and parameter types from public header files.
   - Classifies arguments into semantic categories (`BUFFER_DATA`, `BUFFER_SIZE`, `STRING_PARAM`, `SCALAR_NUMERIC`, `CONTEXT_HANDLE`).
   - Detects lifecycle management pairs (`init`/`create` paired with `free`/`destroy`/`cleanup`).
4. **Autonomous Harness Synthesizer & Linker (`auto_harness_synth.py`)**:
   - Synthesizes robust `LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)` wrappers.
   - Implements FuzzedDataProvider buffer slicing and safe teardown.
   - Compiles and links the harness directly against the project's compiled objects using the compilation database.
