#!/usr/bin/env python3
"""
build_interceptor.py - Autonomous Build System Ingestion & Compilation Database Generator
Detects project build systems, intercepts compiler invocations, and produces compile_commands.json.
"""

import os
import sys
import json
import shutil
import argparse
import subprocess
import glob
import shlex
from pathlib import Path

BUILD_TYPES = ["cmake", "autotools", "make", "meson", "raw"]

def detect_build_system(project_dir: str) -> str:
    """Detects the underlying build system by checking signature files."""
    p = Path(project_dir).resolve()
    if (p / "CMakeLists.txt").exists():
        return "cmake"
    if (p / "configure.ac").exists() or (p / "configure.in").exists() or (p / "configure").exists():
        return "autotools"
    if (p / "meson.build").exists():
        return "meson"
    if (p / "Makefile").exists() or (p / "makefile").exists() or (p / "GNUmakefile").exists():
        return "make"
    
    # Check if there are any C/C++ source files
    c_sources = list(p.rglob("*.c")) + list(p.rglob("*.cpp")) + list(p.rglob("*.cc"))
    if c_sources:
        return "raw"
    
    return "unknown"

def find_include_dirs_and_headers(project_dir: str):
    """Scans project directory recursively to discover all include directories and headers."""
    p = Path(project_dir).resolve()
    include_dirs = set()
    headers = []

    for ext in ["*.h", "*.hpp", "*.hxx"]:
        for h in p.rglob(ext):
            headers.append(str(h))
            include_dirs.add(str(h.parent))
            
    # Standard common include directories if they exist
    for cand in ["include", "inc", "src", "lib"]:
        cand_p = p / cand
        if cand_p.is_dir():
            include_dirs.add(str(cand_p))

    return sorted(list(include_dirs)), sorted(headers)

def synthesize_raw_compile_commands(project_dir: str, out_dir: str) -> str:
    """Synthesizes a compile_commands.json for projects without a formal build system."""
    p = Path(project_dir).resolve()
    include_dirs, _ = find_include_dirs_and_headers(project_dir)
    
    inc_flags = " ".join([f'-I"{d}"' for d in include_dirs])
    
    sources = []
    for ext in ["*.c", "*.cpp", "*.cc", "*.cxx"]:
        for s in p.rglob(ext):
            # Ignore test or benchmark directories by heuristic if wanted, but keep all for completeness
            sources.append(s)

    entries = []
    for src in sources:
        compiler = "clang++" if src.suffix in [".cpp", ".cc", ".cxx"] else "clang"
        obj_name = str(src.with_suffix(".o"))
        cmd = f'{compiler} -O1 -g -fsanitize=address,undefined {inc_flags} -c "{src}" -o "{obj_name}"'
        entries.append({
            "directory": str(p),
            "command": cmd,
            "file": str(src),
            "output": obj_name
        })

    os.makedirs(out_dir, exist_ok=True)
    comp_db_path = os.path.join(out_dir, "compile_commands.json")
    with open(comp_db_path, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)

    return comp_db_path

def parse_compile_database(comp_db_path: str, project_dir: str) -> dict:
    """Parses compile_commands.json into a structured build manifest."""
    if not os.path.exists(comp_db_path):
        return {"error": f"File not found: {comp_db_path}"}

    with open(comp_db_path, "r", encoding="utf-8") as f:
        try:
            entries = json.load(f)
        except Exception as e:
            return {"error": f"Failed to parse JSON: {e}"}

    include_dirs = set()
    definitions = set()
    sources = []
    objects = []
    c_flags = set()
    libraries = set()

    for item in entries:
        file_path = item.get("file", "")
        if file_path:
            sources.append(file_path)
            
        output = item.get("output", "")
        if output:
            objects.append(output)
            
        cmd_str = item.get("command", "")
        tokens = []
        if cmd_str:
            tokens = shlex.split(cmd_str)
        elif "arguments" in item:
            tokens = item["arguments"]

        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok.startswith("-I"):
                val = tok[2:] if len(tok) > 2 else (tokens[i+1] if i + 1 < len(tokens) else "")
                if val:
                    include_dirs.add(val.strip('"\''))
                if len(tok) == 2 and i + 1 < len(tokens):
                    i += 1
            elif tok.startswith("-isystem"):
                if i + 1 < len(tokens):
                    include_dirs.add(tokens[i+1].strip('"\''))
                    i += 1
            elif tok.startswith("-D"):
                val = tok[2:] if len(tok) > 2 else (tokens[i+1] if i + 1 < len(tokens) else "")
                if val:
                    definitions.add(val.strip('"\''))
                if len(tok) == 2 and i + 1 < len(tokens):
                    i += 1
            elif tok.startswith("-l") or tok.startswith("-L") or tok.endswith(".a") or tok.endswith(".so"):
                libraries.add(tok)
            elif tok.startswith("-f") or tok.startswith("-W") or tok.startswith("-m"):
                c_flags.add(tok)
            i += 1

    # Also automatically discover all header directories in project
    discovered_inc, headers = find_include_dirs_and_headers(project_dir)
    for inc in discovered_inc:
        include_dirs.add(inc)

    manifest = {
        "project_dir": os.path.abspath(project_dir),
        "compile_commands_path": os.path.abspath(comp_db_path),
        "total_units": len(entries),
        "sources": sorted(list(set(sources))),
        "objects": sorted(list(set(objects))),
        "include_dirs": sorted(list(include_dirs)),
        "definitions": sorted(list(definitions)),
        "libraries": sorted(list(libraries)),
        "c_flags": sorted(list(c_flags)),
        "headers": headers
    }
    return manifest

def run_cmake_export(project_dir: str, out_dir: str, extra_args: list) -> str:
    """Executes CMake to configure and export compile_commands.json."""
    build_dir = os.path.join(out_dir, "build_cmake")
    os.makedirs(build_dir, exist_ok=True)
    
    cmd = ["cmake", "-S", project_dir, "-B", build_dir, "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]
    if extra_args:
        cmd.extend(extra_args)
        
    res = subprocess.run(cmd, capture_output=True, text=True)
    comp_file = os.path.join(build_dir, "compile_commands.json")
    if os.path.exists(comp_file):
        dest = os.path.join(out_dir, "compile_commands.json")
        shutil.copyfile(comp_file, dest)
        return dest
    return ""


def run_meson_export(project_dir: str, out_dir: str, extra_args: list = None) -> str:
    """Executes Meson setup to configure project and export compile_commands.json."""
    build_dir = os.path.join(out_dir, "build_meson")
    os.makedirs(build_dir, exist_ok=True)
    cmd = ["meson", "setup", build_dir, project_dir]
    if os.path.exists(os.path.join(build_dir, "meson-private")):
        cmd.append("--wipe")
    if extra_args:
        cmd.extend(extra_args)

    res = subprocess.run(cmd, capture_output=True, text=True)
    comp_file = os.path.join(build_dir, "compile_commands.json")
    if not os.path.exists(comp_file) and shutil.which("ninja"):
        try:
            comp_res = subprocess.run(["ninja", "-C", build_dir, "-t", "compdb"], capture_output=True, text=True)
            if comp_res.returncode == 0 and comp_res.stdout.strip().startswith("["):
                with open(comp_file, "w", encoding="utf-8") as cf:
                    cf.write(comp_res.stdout)
        except Exception:
            pass
    if os.path.exists(comp_file):
        dest = os.path.join(out_dir, "compile_commands.json")
        shutil.copyfile(comp_file, dest)
        return dest
    return ""

def run_bear_build(project_dir: str, out_dir: str, build_cmd: list) -> str:
    """Runs a build under bear to generate compile_commands.json."""
    os.makedirs(out_dir, exist_ok=True)
    dest = os.path.join(out_dir, "compile_commands.json")
    
    bear_cmd = ["bear", "--output", dest, "--"] + build_cmd
    res = subprocess.run(bear_cmd, cwd=project_dir, capture_output=True, text=True)
    if os.path.exists(dest) and os.path.getsize(dest) > 5:
        return dest
    return ""

def main():
    parser = argparse.ArgumentParser(description="Autonomous Build Ingestion & Compile Database Generator")
    parser.add_argument("--project-dir", required=True, help="Path to project directory")
    parser.add_argument("--build-type", choices=BUILD_TYPES + ["auto"], default="auto", help="Project build type")
    parser.add_argument("--out-dir", default="./build_workspace", help="Output directory for manifests")
    parser.add_argument("--build-cmd", nargs="*", default=[], help="Custom build command (e.g. make -j4)")
    parser.add_argument("--build-cmd-str", default="", help="Custom build command as single string (safe for flags like -j4)")
    parser.add_argument("--extra-cmake-args", nargs="*", default=[], help="Extra arguments for CMake")
    
    args = parser.parse_args()

    project_dir = os.path.abspath(args.project_dir)
    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)

    build_type = args.build_type
    if build_type == "auto":
        build_type = detect_build_system(project_dir)

    compile_db_path = ""
    
    # 1. Try CMake if detected
    if build_type == "cmake" and shutil.which("cmake"):
        compile_db_path = run_cmake_export(project_dir, out_dir, args.extra_cmake_args)

    # 1b. Try Meson setup if detected
    if not compile_db_path and build_type == "meson" and shutil.which("meson"):
        compile_db_path = run_meson_export(project_dir, out_dir, args.extra_cmake_args)

    # 2. Try Bear if make/autotools and bear is available
    if not compile_db_path and build_type in ["make", "autotools"] and shutil.which("bear"):
        if args.build_cmd_str.strip():
            cmd = shlex.split(args.build_cmd_str.strip())
        else:
            cmd = args.build_cmd if args.build_cmd else ["make"]
        compile_db_path = run_bear_build(project_dir, out_dir, cmd)

    # 3. Fallback: Synthesize compilation database directly
    if not compile_db_path or not os.path.exists(compile_db_path):
        compile_db_path = synthesize_raw_compile_commands(project_dir, out_dir)

    # Parse and generate manifest
    manifest = parse_compile_database(compile_db_path, project_dir)
    manifest_path = os.path.join(out_dir, "build_manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    result = {
        "status": "success",
        "build_type": build_type,
        "compile_commands_path": compile_db_path,
        "manifest_path": manifest_path,
        "summary": {
            "total_units": manifest.get("total_units", 0),
            "sources_count": len(manifest.get("sources", [])),
            "headers_count": len(manifest.get("headers", [])),
            "include_dirs_count": len(manifest.get("include_dirs", [])),
            "definitions_count": len(manifest.get("definitions", []))
        }
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
