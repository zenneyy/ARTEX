#!/usr/bin/env python3
"""
compiler_wrapper.py - Autonomous Compiler Instrumentation & Interception Wrapper
Transparently wraps clang/clang++/gcc/g++ to inject sanitizers, debug symbols,
and coverage instrumentation while logging compilation units.
"""

import os
import sys
import json
import time
import subprocess
import shlex
try:
    import fcntl
except ImportError:
    fcntl = None
try:
    import msvcrt
except ImportError:
    msvcrt = None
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

_SOURCE_EXTS = (".c", ".cc", ".cpp", ".cxx", ".c++", ".s", ".m", ".mm")
_ARG_TAKING_FLAGS = {"-o", "-I", "-isystem", "-iquote", "-L", "-l", "-MF", "-MT", "-MQ", "-include", "-imacros", "-x"}


def _quote_cmd(args: list) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline([str(a) for a in args])
    return " ".join(shlex.quote(str(a)) for a in args)


def _find_source_and_output(args: list) -> tuple[str, str]:
    src_file = ""
    out_file = ""
    skip_next = False
    for i, a in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if a == "-o" and i + 1 < len(args):
            out_file = args[i + 1]
            skip_next = True
            continue
        if a in _ARG_TAKING_FLAGS:
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        if a.lower().endswith(_SOURCE_EXTS) and not src_file:
            src_file = a
    return src_file, out_file


def is_configure_or_check(args: list) -> bool:
    """Checks if the compiler call is a configure test, probe, or version check."""
    check_flags = {
        "-v", "--version", "-E", "-M", "-MM", "/?", "--help",
        "-print-prog-name", "-print-file-name", "-print-search-dirs",
        "-print-multiarch", "-print-libgcc-file-name",
        "-dumpmachine", "-dumpversion", "-dumpfullversion",
    }
    for a in args:
        if a in check_flags:
            return True
        if a.startswith(("-print-prog-name=", "-print-file-name=", "-print-multi", "-dump")):
            return True
        if "conftest" in a or "CompilerId" in a or "CMakeScratch" in a:
            return True
    return False


def _acquire_lock(lock_fd):
    if lock_fd is None:
        return
    if fcntl is not None:
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX)
    elif msvcrt is not None:
        lock_fd.seek(0)
        lock_fd.write("0")
        lock_fd.flush()
        lock_fd.seek(0)
        for _ in range(50):
            try:
                msvcrt.locking(lock_fd.fileno(), msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                time.sleep(0.02)
        msvcrt.locking(lock_fd.fileno(), msvcrt.LK_LOCK, 1)


def _release_lock(lock_fd):
    if lock_fd is None:
        return
    if fcntl is not None:
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
    elif msvcrt is not None:
        try:
            lock_fd.seek(0)
            msvcrt.locking(lock_fd.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass


def record_compilation(args: list, cwd: str, log_file: str):
    """Appends compilation step to interception log with cross-platform file locking."""
    if not log_file:
        return
    try:
        src_file, out_file = _find_source_and_output(args)
        entry = {
            "directory": cwd,
            "command": _quote_cmd(args),
            "arguments": args
        }
        if src_file:
            entry["file"] = src_file
        if out_file:
            entry["output"] = out_file

        lock_dir = os.path.dirname(os.path.abspath(log_file))
        if lock_dir:
            os.makedirs(lock_dir, exist_ok=True)
        lock_path = log_file + ".lock"
        lock_fd = open(lock_path, "a+", encoding="utf-8") if (fcntl is not None or msvcrt is not None) else None
        _acquire_lock(lock_fd)
        try:
            entries = []
            if os.path.exists(log_file):
                with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                    try:
                        entries = json.load(f)
                    except Exception:
                        entries = []
            entries.append(entry)
            tmp_log = f"{log_file}.{os.getpid()}.tmp"
            with open(tmp_log, "w", encoding="utf-8") as f:
                json.dump(entries, f, indent=2)
            for attempt in range(5):
                try:
                    os.replace(tmp_log, log_file)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.02 * (attempt + 1))
        finally:
            if lock_fd is not None:
                _release_lock(lock_fd)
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

    if os.path.isabs(name) and os.path.isfile(name) and (os.name == "nt" or os.access(name, os.X_OK)) and not _is_wrapper(name):
        return name
    found = shutil.which(name)
    if found and not _is_wrapper(found):
        return found

    is_cxx = "++" in name
    candidates = []
    env_cc = os.environ.get("CXX" if is_cxx else "CC", "")
    if env_cc and not _is_wrapper(env_cc):
        candidates.append(env_cc)

    if os.name == "nt":
        exe_names = ["clang++.exe", "g++.exe", "clang-cl.exe"] if is_cxx else ["clang.exe", "gcc.exe", "clang-cl.exe"]
        for base_dir in (
            r"C:\Program Files\LLVM\bin",
            r"C:\msys64\ucrt64\bin",
            r"C:\msys64\mingw64\bin",
            r"C:\TDM-GCC-64\bin",
        ):
            for ex in exe_names:
                candidates.append(os.path.join(base_dir, ex))
        candidates.extend(exe_names)
    else:
        candidates.extend([f"/usr/bin/{name}", f"/usr/local/bin/{name}"])
        if is_cxx:
            candidates.extend(["/usr/bin/clang++", "/usr/bin/clang++-18", "/usr/bin/clang++-17", "/usr/bin/g++", "g++"])
        else:
            candidates.extend(["/usr/bin/clang", "/usr/bin/clang-18", "/usr/bin/clang-17", "/usr/bin/clang-16", "/usr/bin/gcc", "gcc"])

    for c in candidates:
        if not c:
            continue
        if os.path.isabs(c) and os.path.isfile(c) and (os.name == "nt" or os.access(c, os.X_OK)) and not _is_wrapper(c):
            return c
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
    raw_mode = os.environ.get("ARTEX_SANITIZER_MODE", "asan+ubsan").strip().lower()
    if raw_mode and raw_mode not in SANITIZER_PROFILES:
        sys.stderr.write(
            f"[artex-compiler] Warning: invalid ARTEX_SANITIZER_MODE={raw_mode!r}; "
            f"valid={','.join(sorted(SANITIZER_PROFILES))}; defaulting to 'asan+ubsan'\n"
        )
        sanitizer_mode = "asan+ubsan"
    else:
        sanitizer_mode = raw_mode or "asan+ubsan"

    cwd = os.getcwd()

    # If it's a configure check, don't modify flags to avoid breaking checks
    if is_configure_or_check(raw_args):
        cmd = [real_compiler] + raw_args
        res = subprocess.run(cmd)
        sys.exit(res.returncode)

    is_compile_only = "-c" in raw_args or "--compile" in raw_args
    src_file, _ = _find_source_and_output(raw_args)
    is_compile_step = is_compile_only or bool(src_file)
    compiler_base = os.path.basename(real_compiler).lower()
    is_clang = "clang" in compiler_base

    injected = []
    if not disable_sanitizers:
        profile = SANITIZER_PROFILES[sanitizer_mode]
        target_flags = profile["compile"] if is_compile_step else profile["link"]

        for f in target_flags:
            if not is_clang and "fuzzer-no-link" in f:
                # GCC does not support fuzzer-no-link; strip it
                f_clean = f.replace("fuzzer-no-link,", "")
                injected.append(f_clean)
            else:
                injected.append(f)

    if enable_sancov and is_compile_step:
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
