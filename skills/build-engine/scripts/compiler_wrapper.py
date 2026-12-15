#!/usr/bin/env python3
"""
compiler_wrapper.py - Autonomous Compiler Instrumentation & Interception Wrapper
Transparently wraps clang/clang++/gcc/g++ to inject sanitizers, debug symbols,
and coverage instrumentation while logging compilation units.
"""

import os
import sys
import json
import subprocess
import shlex
try:
    import fcntl
except ImportError:
    fcntl = None
from pathlib import Path

# Multi-Sanitizer Matrix profiles
SANITIZER_PROFILES = {
    "asan+ubsan": {
        "compile": ["-fsanitize=fuzzer-no-link,address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer", "-g", "-O1"],
        "link": ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    },
    "asan": {
        "compile": ["-fsanitize=fuzzer-no-link,address,undefined", "-fno-omit-frame-pointer", "-g", "-O1"],
        "link": ["-fsanitize=address,undefined"]
    },
    "msan": {
        "compile": ["-fsanitize=fuzzer-no-link,memory", "-fsanitize-memory-track-origins=2", "-fno-omit-frame-pointer", "-g", "-O1"],
        "link": ["-fsanitize=memory"]
    },
    "ubsan": {
        "compile": ["-fsanitize=fuzzer-no-link,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer", "-g", "-O1"],
        "link": ["-fsanitize=undefined", "-fno-sanitize-recover=all"]
    },
    "tsan": {
        "compile": ["-fsanitize=fuzzer-no-link,thread", "-fno-omit-frame-pointer", "-g", "-O1"],
        "link": ["-fsanitize=thread"]
    }
}

# Legacy fallback
COMPILATION_FLAGS = SANITIZER_PROFILES["asan"]["compile"]
LINKING_FLAGS = SANITIZER_PROFILES["asan"]["link"]

COVERAGE_FLAGS = [
    "-fprofile-instr-generate",
    "-fcoverage-mapping"
]

SANCOV_FLAGS = [
    "-fsanitize-coverage=trace-pc-guard,trace-cmp"
]

def is_configure_or_check(args: list) -> bool:
    """Checks if the compiler call is a configure test or version check."""
    check_flags = ["-v", "--version", "-E", "-M", "-MM", "/?", "--help", "-print-prog-name", "-print-file-name"]
    for a in args:
        if a in check_flags:
            return True
        if "conftest" in a: # Typical autoconf conftest file
            return True
    return False

def record_compilation(args: list, cwd: str, log_file: str):
    """Appends compilation step to interception log."""
    if not log_file:
        return
    try:
        entry = {
            "directory": cwd,
            "command": " ".join([shlex.quote(a) for a in args]),
            "arguments": args
        }
        # Find input file and output file if possible
        for i, a in enumerate(args):
            if a in ["-c", "--compile"] and i + 1 < len(args):
                entry["file"] = args[i + 1]
            elif a == "-o" and i + 1 < len(args):
                entry["output"] = args[i + 1]

        lock_path = log_file + ".lock"
        lock_fd = open(lock_path, "w") if fcntl is not None else None
        if lock_fd is not None:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX)
        try:
            entries = []
            if os.path.exists(log_file):
                with open(log_file, "r", encoding="utf-8") as f:
                    try:
                        entries = json.load(f)
                    except Exception:
                        entries = []
            entries.append(entry)
            tmp_log = f"{log_file}.{os.getpid()}.tmp"
            with open(tmp_log, "w", encoding="utf-8") as f:
                json.dump(entries, f, indent=2)
            os.replace(tmp_log, log_file)
        finally:
            if lock_fd is not None:
                fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
                lock_fd.close()
    except Exception:
        pass

def resolve_compiler(name: str) -> str:
    """Resolve real compiler binary without recursively invoking this wrapper script."""
    import shutil
    self_real = os.path.realpath(__file__)
    self_dir = os.path.dirname(self_real)

    def _is_wrapper(cand: str) -> bool:
        try:
            rc = os.path.realpath(cand)
            if rc == self_real:
                return True
            b = os.path.basename(cand).lower()
            if os.path.dirname(rc) == self_dir and b.startswith("artex-"):
                return True
        except Exception:
            pass
        return False

    if os.path.isabs(name) and os.path.isfile(name) and os.access(name, os.X_OK) and not _is_wrapper(name):
        return name
    found = shutil.which(name)
    if found and not _is_wrapper(found):
        return found
    candidates = [
        f"/usr/bin/{name}",
        f"/usr/local/bin/{name}",
    ]
    env_cc = os.environ.get("CC" if "++" not in name else "CXX", "")
    if env_cc and not _is_wrapper(env_cc):
        candidates.insert(0, env_cc)
    if "clang" in name:
        candidates.extend(["/usr/bin/clang", "/usr/bin/clang-18", "/usr/bin/clang-17", "/usr/bin/clang-16", "/usr/bin/gcc", "gcc"])
    elif "clang++" in name or "g++" in name:
        candidates.extend(["/usr/bin/clang++", "/usr/bin/clang++-18", "/usr/bin/clang++-17", "/usr/bin/g++", "g++"])
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK) and not _is_wrapper(c):
            return c
        if c:
            p = shutil.which(c)
            if p and not _is_wrapper(p):
                return p
    return name

def main():
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: compiler_wrapper.py <real_compiler> [args...]\n")
        sys.exit(1)

    real_compiler = resolve_compiler(sys.argv[1])
    raw_args = sys.argv[2:]

    # Check environment toggles
    log_file = os.environ.get("ARTEX_COMPILE_LOG", "")
    enable_coverage = os.environ.get("ARTEX_INSTRUMENT_COVERAGE", "0") == "1"
    enable_sancov = os.environ.get("ARTEX_INSTRUMENT_SANCOV", "0") == "1"
    disable_sanitizers = os.environ.get("ARTEX_DISABLE_SANITIZERS", "0") == "1"
    sanitizer_mode = os.environ.get("ARTEX_SANITIZER_MODE", "asan+ubsan").lower()
    if sanitizer_mode not in SANITIZER_PROFILES:
        sanitizer_mode = "asan"

    cwd = os.getcwd()

    # If it's a configure check, don't modify flags to avoid breaking checks
    if is_configure_or_check(raw_args):
        cmd = [real_compiler] + raw_args
        res = subprocess.run(cmd)
        sys.exit(res.returncode)

    # Determine if this is a compile-only step (-c)
    is_compile_only = "-c" in raw_args

    injected = []
    if not disable_sanitizers:
        profile = SANITIZER_PROFILES[sanitizer_mode]
        target_flags = profile["compile"] if is_compile_only else profile["link"]

        # Adapt for GCC if compiler is not clang
        is_clang = "clang" in real_compiler.lower()
        for f in target_flags:
            if not is_clang and "fuzzer-no-link" in f:
                # GCC does not support fuzzer-no-link; strip it
                f_clean = f.replace("fuzzer-no-link,", "")
                injected.append(f_clean)
            else:
                injected.append(f)

    if enable_sancov and is_compile_only:
        is_clang = "clang" in os.path.basename(real_compiler).lower()
        injected.append("-fsanitize-coverage=trace-pc-guard,trace-cmp" if is_clang else "-fsanitize-coverage=trace-pc,trace-cmp")

    if enable_coverage:
        injected.extend(COVERAGE_FLAGS)

    # Construct final argument list
    final_args = [real_compiler] + injected + raw_args

    # Record to log
    record_compilation(final_args, cwd, log_file)

    # Execute underlying compiler
    res = subprocess.run(final_args)
    sys.exit(res.returncode)

if __name__ == "__main__":
    main()
