#!/usr/bin/env python3
"""
patch_synthesizer.py - Self-Correcting Multi-Language AST Patch Synthesizer & Diff Engine
=========================================================================================
Part of the ARTEX Dual-Use Cyber Reasoning System (DARPA AIxCC Standard).

Features:
  1. Multi-Language AST Context Inspection: Uses native Tree-sitter grammars (when
     installed via cpg-taint's tree_sitter_engine) + structural AST fallback across
     C, C++, Go, Java, Python, JavaScript/TypeScript to extract enclosing function
     return types, valid in-scope variables/array sizes, and cleanup blocks.
  2. Closed-Loop Compiler/Test/Differential Feedback: Parses
     `=== PREVIOUS REPAIR ITERATION FAILURE DIAGNOSTICS ===` (`BUILD_FAILURE`,
     `REGRESSION_TEST_FAILURE`, `POV_STILL_EXPLOITABLE`, `DIFFERENTIAL_FUZZ_COUNTEREXAMPLE`)
     and adapts strategy across iterations without emitting undeclared variables.
  3. Zero Undeclared Synthetic Identifiers: Strictly avoids fabricated `Size`/`Data`
     identifiers; resolves real in-scope identifiers or safe literal clamps.
"""

import argparse
import difflib
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path


def _locate_cpg_scripts_dir() -> str | None:
    candidates = []
    skill_dir = (os.environ.get("ARTEX_SKILL_DIR") or "").strip()
    if skill_dir:
        candidates.append(os.path.join(skill_dir, "cpg-taint", "scripts"))
    candidates.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "cpg-taint", "scripts")))
    skills_path = (os.environ.get("ARTEX_SKILLS_PATH") or "").strip()
    if skills_path:
        candidates.append(os.path.join(skills_path, "cpg-taint", "scripts"))
    for cand in candidates:
        if os.path.isdir(cand):
            return cand
    return None


_CPG_DIR = _locate_cpg_scripts_dir()
if _CPG_DIR and _CPG_DIR not in sys.path:
    sys.path.insert(0, _CPG_DIR)

try:
    from tree_sitter_engine import _TS_PARSERS, LANGUAGE_EXTENSIONS  # type: ignore
except Exception:
    _TS_PARSERS = {}
    LANGUAGE_EXTENSIONS = {
        ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp",
        ".go": "go", ".py": "python", ".java": "java",
        ".js": "javascript", ".ts": "typescript",
    }


def _default_bounds_limit() -> int:
    raw = (os.environ.get("ARTEX_DEFAULT_BOUNDS_LIMIT") or "").strip()
    if not raw:
        return 4096
    try:
        return max(0, int(raw))
    except ValueError:
        return 4096


def _find_declared_array_len(original_lines, var_name, before_idx):
    """Inspect preceding lines for a fixed stack/global array declaration matching var_name[N]."""
    clean = re.sub(r"[^A-Za-z0-9_]", "", var_name.strip())
    if not clean:
        return None
    decl_re = re.compile(
        rf"\b(?:const\s+)?(?:char|signed\s+char|unsigned\s+char|uint8_t|int8_t|wchar_t|int|uint32_t|int32_t)\s+{re.escape(clean)}\s*\[\s*(\d+|[A-Za-z_][A-Za-z0-9_]*)\s*\]"
    )
    start = max(0, before_idx - 160)
    for line in reversed(original_lines[start:before_idx]):
        m = decl_re.search(line)
        if m:
            return m.group(1)
    return None


def _detect_lang(source_file: str) -> str:
    ext = Path(source_file or "file.c").suffix.lower()
    return LANGUAGE_EXTENSIONS.get(ext, "c")


def _extract_ts_enclosing_function(source_text: str, lang: str, fault_line: int) -> dict | None:
    """Query Tree-sitter AST for enclosing function node, return type, params, and locals."""
    parser = _TS_PARSERS.get(lang)
    if parser is None:
        return None
    try:
        tree = parser.parse(source_text.encode("utf-8", errors="replace"))
        root = tree.root_node
        target_row = max(0, fault_line - 1)
        func_node = None

        def visit(node):
            nonlocal func_node
            if node.start_point[0] <= target_row <= node.end_point[0]:
                if node.type in (
                    "function_definition", "function_declaration",
                    "method_declaration", "function_item",
                ):
                    func_node = node
                for ch in node.children:
                    visit(ch)

        visit(root)
        if func_node is None:
            return None

        src_bytes = source_text.encode("utf-8", errors="replace")
        func_text = src_bytes[func_node.start_byte:func_node.end_byte].decode("utf-8", errors="replace")
        header_line = func_text.split("{", 1)[0]
        return {
            "header": header_line,
            "body": func_text,
            "start_line": func_node.start_point[0] + 1,
            "end_line": func_node.end_point[0] + 1,
        }
    except Exception:
        return None


def _inspect_enclosing_context(original_lines, fault_line: int, source_file: str = "file.c") -> dict:
    """Resolve language, return statement suitable for function signature, in-scope identifiers, and cleanup labels."""
    lang = _detect_lang(source_file)
    source_text = "".join(original_lines)
    idx = min(max(0, fault_line - 1), max(0, len(original_lines) - 1))

    ts_info = _extract_ts_enclosing_function(source_text, lang, fault_line)
    header = ts_info["header"] if ts_info else ""
    func_body = ts_info["body"] if ts_info else "".join(original_lines[max(0, idx - 60):min(len(original_lines), idx + 40)])

    if not header and lang in ("c", "cpp", "java"):
        sig_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_\s\*]+?)\s+[A-Za-z_][A-Za-z0-9_]*\s*\(([^)]*)\)")
        for j in range(idx, max(-1, idx - 80), -1):
            m = sig_re.match(original_lines[j])
            if m and not original_lines[j].lstrip().startswith(("if", "for", "while", "switch", "return")):
                header = original_lines[j]
                break

    ret_stmt = "return -1;"
    if lang == "python":
        ret_stmt = "return None"
    elif lang in ("javascript", "typescript"):
        ret_stmt = "return null;"
    elif lang == "go":
        go_hdr = header
        if not go_hdr:
            for j in range(idx, max(-1, idx - 80), -1):
                if re.match(r"^\s*func\s+", original_lines[j]):
                    go_hdr = original_lines[j]
                    break
        if "error" in go_hdr:
            ret_stmt = 'return nil' if "error)" not in go_hdr else 'return fmt.Errorf("invalid input bounds")'
        else:
            ret_stmt = "return"
    else:
        hdr_low = " ".join(header.lower().split())
        if re.search(r"\bvoid\b", hdr_low) and "*" not in hdr_low.split("(")[0]:
            ret_stmt = "return;"
        elif "*" in hdr_low.split("(")[0]:
            ret_stmt = "return NULL;"
        elif re.search(r"\bbool\b", hdr_low):
            ret_stmt = "return false;"
        else:
            m_ret = re.findall(r"\breturn\s*([^;]*);", func_body)
            for rv in m_ret:
                rv_s = rv.strip()
                if rv_s == "":
                    ret_stmt = "return;"
                    break
                if rv_s in ("NULL", "nullptr"):
                    ret_stmt = f"return {rv_s};"
                    break
                if rv_s in ("false", "0", "-1"):
                    ret_stmt = f"return {rv_s};"
                    break

    cleanup_label = None
    for lbl in ("cleanup", "err", "error", "out", "fail", "done"):
        if re.search(rf"^\s*{lbl}\s*:", func_body, re.M):
            cleanup_label = lbl
            break

    in_scope_vars = []
    if "(" in header and ")" in header:
        param_str = header.split("(", 1)[1].rsplit(")", 1)[0]
        for p in param_str.split(","):
            toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", p)
            if toks and toks[-1] not in ("void", "const", "int", "char", "size_t", "uint8_t"):
                in_scope_vars.append(toks[-1])

    for line in original_lines[max(0, idx - 80):idx]:
        for vm in re.finditer(r"\b(?:size_t|ssize_t|int|unsigned|uint32_t|char\s*\*|uint8_t\s*\*|var)\s+([A-Za-z_][A-Za-z0-9_]*)\b", line):
            v = vm.group(1)
            if v not in in_scope_vars:
                in_scope_vars.append(v)

    return {
        "lang": lang,
        "ret_stmt": ret_stmt,
        "cleanup_label": cleanup_label,
        "in_scope_vars": in_scope_vars,
    }


def parse_repair_feedback(context_hint: str) -> dict:
    """Extract iteration diagnostics from previous build/test/PoV/differential-fuzz failures."""
    diag = {
        "build_failure": False,
        "regression_failure": False,
        "pov_still_exploitable": False,
        "diff_counterexample": False,
        "void_return_error": False,
        "undeclared_syms": set(),
        "diag_lines": [],
    }
    if not context_hint:
        return diag

    marker = "=== PREVIOUS REPAIR ITERATION FAILURE DIAGNOSTICS ==="
    text = context_hint.split(marker, 1)[-1] if marker in context_hint else context_hint
    low = text.lower()
    diag["build_failure"] = "build_failure:" in low or "error:" in low
    diag["regression_failure"] = "regression_test_failure:" in low
    diag["pov_still_exploitable"] = "pov_still_exploitable:" in low
    diag["diff_counterexample"] = "differential_fuzz_counterexample:" in low
    diag["void_return_error"] = "in a function returning void" in low or ("void function" in low and "should not return a value" in low)

    for m in re.finditer(r"(?:use of undeclared identifier|undeclared identifier|undefined:)\s*['`]?([A-Za-z_][A-Za-z0-9_]*)", text):
        diag["undeclared_syms"].add(m.group(1))
    diag["diag_lines"] = [ln.strip() for ln in text.splitlines() if ln.strip()][:12]
    return diag


def synthesize_patch_lines(original_lines, fault_line, vuln_class, context_hint="", source_file="file.c"):
    """
    Synthesizes modified source lines using AST inspection + feedback diagnostics from previous attempts.
    fault_line is 1-indexed.
    """
    if fault_line < 1 or fault_line > len(original_lines):
        fault_line = min(max(1, fault_line), len(original_lines))

    idx = fault_line - 1
    target_line = original_lines[idx]
    indent = re.match(r"^\s*", target_line).group(0)

    vuln_lower = vuln_class.lower()
    patched = list(original_lines)
    ctx_info = _inspect_enclosing_context(original_lines, fault_line, source_file)
    fb = parse_repair_feedback(context_hint)

    ret_stmt = ctx_info["ret_stmt"]
    if fb["void_return_error"] and ctx_info["lang"] in ("c", "cpp"):
        ret_stmt = "return;"
    action_stmt = f"goto {ctx_info['cleanup_label']};" if (ctx_info["cleanup_label"] and fb["pov_still_exploitable"]) else ret_stmt
    lang = ctx_info["lang"]

    if lang == "python":
        idx_m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*([A-Za-z_][A-Za-z0-9_]*)\s*\]", target_line)
        if idx_m:
            arr, iv = idx_m.group(1), idx_m.group(2)
            patched.insert(idx, f"{indent}if not isinstance({iv}, int) or {iv} < 0 or {iv} >= len({arr}):  # ARTEX Bounds Guard\n{indent}    {ret_stmt}\n")
            return patched
        if "subprocess" in target_line or "os.system" in target_line:
            patched.insert(idx, f"{indent}raise ValueError('Blocked untrusted execution path')  # ARTEX Sink Guard\n")
            return patched

    # 1. Use-After-Free or Double-Free
    if "use-after-free" in vuln_lower or "uaf" in vuln_lower or "double-free" in vuln_lower:
        free_match = re.search(r"free\s*\(\s*([a-zA-Z0-9_\->\.\*]+)\s*\)", target_line)
        if free_match:
            ptr_name = free_match.group(1).strip()
            fix_code = (
                f"{indent}if ({ptr_name} != NULL) {{\n"
                f"{indent}    free({ptr_name});\n"
                f"{indent}    {ptr_name} = NULL;\n"
                f"{indent}}}\n"
            )
            patched[idx] = fix_code
        else:
            ptr_match = re.search(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:->|\[)", target_line)
            ptr_name = ptr_match.group(1) if ptr_match else next((v for v in ctx_info["in_scope_vars"]), "")
            if ptr_name and ptr_name not in fb["undeclared_syms"]:
                guard = f"{indent}if ({ptr_name} == NULL) {{ {action_stmt} }} /* ARTEX UAF Guard */\n"
                patched.insert(idx, guard)

    # 2. Buffer Overflows & Out-of-Bounds
    elif "buffer-overflow" in vuln_lower or "out-of-bounds" in vuln_lower or "overflow" in vuln_lower or fb["diff_counterexample"]:
        cpy_match = re.search(r"(memcpy|memmove|strncpy|strcpy)\s*\(\s*([^,]+),\s*([^,]+?)(?:,\s*([^)]+))?\)", target_line)
        if cpy_match:
            func = cpy_match.group(1)
            dst = cpy_match.group(2).strip()
            src = cpy_match.group(3).strip()
            size = (cpy_match.group(4) or f"strlen({src})").strip()
            arr_len = _find_declared_array_len(original_lines, dst, idx)
            if arr_len is not None:
                bound_cond = f"(size_t)({size}) > (size_t)({arr_len})" if func != "strcpy" else f"strlen({src}) >= (size_t)({arr_len})"
            else:
                bound_cond = f"sizeof({dst}) != sizeof(void*) && (size_t)({size}) >= sizeof({dst})"

            if fb["regression_failure"] and arr_len is not None and func in ("memcpy", "memmove", "strncpy"):
                clamp_code = (
                    f"{indent}/* ARTEX Bounds Clamp (Regression-Safe): {func} */\n"
                    f"{indent}if ({bound_cond}) {{\n"
                    f"{indent}    {size} = (size_t)({arr_len}) - 1;\n"
                    f"{indent}}}\n"
                )
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", size) and not fb["build_failure"]:
                    patched.insert(idx, clamp_code)
                else:
                    safe_line = re.sub(rf"\b{func}\s*\(\s*{re.escape(dst)}\s*,\s*{re.escape(src)}\s*,[^)]+\)", f"{func}({dst}, {src}, ((size_t)({size}) < (size_t)({arr_len}) ? (size_t)({size}) : (size_t)({arr_len}) - 1))", target_line)
                    patched[idx] = safe_line
            else:
                null_guard = "" if arr_len is not None else f"{dst} == NULL || "
                guard = (
                    f"{indent}/* ARTEX AST Bounds Check before {func} */\n"
                    f"{indent}if ({null_guard}{bound_cond}) {{\n"
                    f"{indent}    {action_stmt}\n"
                    f"{indent}}}\n"
                )
                patched.insert(idx, guard)
        else:
            arr_match = re.search(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*\[\s*([^\]]+)\s*\]", target_line)
            if arr_match:
                arr = arr_match.group(1).strip()
                index_var = arr_match.group(2).strip()
                arr_len = _find_declared_array_len(original_lines, arr, idx)
                if arr_len is not None:
                    bound_cond = f"(size_t)({index_var}) >= (size_t)({arr_len})"
                else:
                    bound_cond = f"sizeof({arr}) != sizeof(void*) && (size_t)({index_var}) >= sizeof({arr})/sizeof({arr}[0])"
                guard = (
                    f"{indent}/* ARTEX Index Range Check: {arr}[{index_var}] */\n"
                    f"{indent}if ({bound_cond}) {{\n"
                    f"{indent}    {action_stmt}\n"
                    f"{indent}}}\n"
                )
                patched.insert(idx, guard)
            else:
                len_var = next((v for v in ctx_info["in_scope_vars"] if any(k in v.lower() for k in ("len", "size", "cnt", "num", "n"))), "")
                ptr_var = next((v for v in ctx_info["in_scope_vars"] if any(k in v.lower() for k in ("buf", "ptr", "data", "str", "in", "src", "dst"))), "")
                bounds_lim = _default_bounds_limit()
                if len_var and len_var not in fb["undeclared_syms"] and bounds_lim > 0:
                    guard = f"{indent}if ((size_t){len_var} > {bounds_lim}) {{ {action_stmt} }} /* ARTEX AST Bounds Guard */\n"
                    patched.insert(idx, guard)
                elif ptr_var and ptr_var not in fb["undeclared_syms"]:
                    guard = f"{indent}if ({ptr_var} == NULL) {{ {action_stmt} }} /* ARTEX AST Null Check */\n"
                    patched.insert(idx, guard)

    # 3. Format String Vulnerabilities
    elif "format" in vuln_lower:
        new_line = re.sub(r"printf\s*\(\s*([^,\)]+)\s*\)", r'printf("%s", \1)', target_line)
        patched[idx] = new_line

    # 4. Null Pointer Dereference / SEGV
    elif "segv" in vuln_lower or "null" in vuln_lower:
        ptr_match = re.search(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:->|\.)", target_line)
        ptr_name = ptr_match.group(1) if ptr_match else next((v for v in ctx_info["in_scope_vars"]), "")
        if ptr_name and ptr_name not in fb["undeclared_syms"]:
            guard = f"{indent}if ({ptr_name} == NULL) {{ {action_stmt} }} /* ARTEX Null Dereference Guard */\n"
            patched.insert(idx, guard)

    # 5. Generic fallback using real AST in-scope pointer check
    else:
        ptr_var = next((v for v in ctx_info["in_scope_vars"] if v not in fb["undeclared_syms"]), "")
        if ptr_var:
            null_val = "NULL" if lang in ("c", "cpp", "java") else ("nil" if lang == "go" else "None")
            if lang == "python":
                guard = f"{indent}if {ptr_var} is None:  # ARTEX AST Safety Guard\n{indent}    {action_stmt}\n"
            else:
                guard = f"{indent}if ({ptr_var} == {null_val}) {{ {action_stmt} }} /* ARTEX AST Safety Guard */\n"
            patched.insert(idx, guard)

    return patched


def generate_unified_diff(original_file, original_lines, patched_lines):
    """Generates standard unified diff formatted string."""
    orig_text = "".join(original_lines)
    patched_text = "".join(patched_lines)
    clean_orig = [l.rstrip("\r") + "\n" for l in orig_text.splitlines()]
    clean_patched = [l.rstrip("\r") + "\n" for l in patched_text.splitlines()]
    diff = difflib.unified_diff(
        clean_orig,
        clean_patched,
        fromfile=f"a/{original_file}",
        tofile=f"b/{original_file}",
    )
    return "".join(diff)


def hash_content(lines):
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def extract_fault_from_trace(trace_text):
    """Extracts faulting file and line across ASan/GDB/LLDB/MSVC/Python/Go traces (POSIX & Windows)."""
    patterns = (
        # ASan/LSan/UBSan: #0 0x... in func C:\path\file.c:42 or /path/file.c:42
        re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+\S+\s+((?:[A-Za-z]:)?[^\s:]+):(\d+)"),
        # GDB: at src/file.c:42
        re.compile(r"\bat\s+((?:[A-Za-z]:)?[^\s:]+):(\d+)"),
        # MSVC / Windows compiler: C:\src\file.c(42): error ...
        re.compile(r"((?:[A-Za-z]:)?[^\s:(]+\.[A-Za-z0-9_]+)\((\d+)\)\s*:"),
        # Python traceback: File "script.py", line 42
        re.compile(r'File\s+"([^"]+)",\s+line\s+(\d+)'),
        # Go stack / compiler: file.go:42
        re.compile(r"((?:[A-Za-z]:)?[^\s:]+\.(?:go|c|cc|cpp|h|hpp|rs|java|py|js|ts)):(\d+)"),
    )
    for pat in patterns:
        match = pat.search(trace_text or "")
        if match:
            return match.group(1), int(match.group(2))
    return None, None


def main():
    parser = argparse.ArgumentParser(description="Self-Correcting AST Semantic Patch Synthesizer & Unified Diff Engine")
    parser.add_argument("--source-file", required=True, help="Path to original source file")
    parser.add_argument("--line", type=int, default=0, help="Fault line number (1-indexed)")
    parser.add_argument("--vuln-class", default="heap-buffer-overflow", help="Vulnerability classification")
    parser.add_argument("--trace-file", default="", help="Optional ASan crash / repair-feedback trace file")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Directory to save generated patch")
    parser.add_argument("--apply", action="store_true", help="Apply the patch directly to the source file")
    parser.add_argument("--rollback", action="store_true", help="Rollback previously applied patch using .orig backup")

    args = parser.parse_args()

    if not os.path.isfile(args.source_file):
        print(json.dumps({"status": "error", "message": f"Source file not found: {args.source_file}"}))
        sys.exit(1)

    backup_file = args.source_file + ".orig"

    if args.rollback:
        if os.path.isfile(backup_file):
            with open(backup_file, "r", encoding="utf-8", errors="replace", newline="") as f:
                orig_data = f.read()
            src_mode = os.stat(backup_file).st_mode
            with open(args.source_file, "w", encoding="utf-8", newline="") as f:
                f.write(orig_data)
            try:
                os.chmod(args.source_file, src_mode)
            except OSError:
                pass
            os.remove(backup_file)
            print(json.dumps({"status": "success", "action": "rollback", "file": args.source_file}))
            return
        print(json.dumps({"status": "error", "message": f"Backup file not found for rollback: {backup_file}"}))
        sys.exit(1)

    orig_mode = os.stat(args.source_file).st_mode
    with open(args.source_file, "r", encoding="utf-8", errors="replace", newline="") as f:
        original_lines = f.readlines()

    trace_content = ""
    if args.trace_file and os.path.isfile(args.trace_file):
        with open(args.trace_file, "r", encoding="utf-8", errors="replace") as f:
            trace_content = f.read()

    fault_line = args.line
    if fault_line <= 0 and trace_content:
        _, detected_line = extract_fault_from_trace(trace_content)
        if detected_line:
            fault_line = detected_line

    if fault_line <= 0:
        fault_line = len(original_lines) // 2 or 1

    patched_lines = synthesize_patch_lines(
        original_lines,
        fault_line,
        args.vuln_class,
        context_hint=trace_content,
        source_file=args.source_file,
    )

    unified_diff = generate_unified_diff(args.source_file, original_lines, patched_lines)

    os.makedirs(args.out_dir, exist_ok=True)
    base_name = os.path.basename(args.source_file)
    patch_filename = f"remediation_{base_name}.patch"
    patch_path = os.path.join(args.out_dir, patch_filename)

    with open(patch_path, "w", encoding="utf-8") as f:
        f.write(unified_diff)

    if args.apply:
        with open(backup_file, "w", encoding="utf-8", newline="") as f:
            f.writelines(original_lines)
        try:
            shutil.copymode(args.source_file, backup_file)
        except OSError:
            pass
        with open(args.source_file, "w", encoding="utf-8", newline="") as f:
            f.writelines(patched_lines)
        try:
            os.chmod(args.source_file, orig_mode)
        except OSError:
            pass

    output = {
        "status": "success",
        "source_file": os.path.abspath(args.source_file),
        "patch_file": os.path.abspath(patch_path),
        "unified_diff": unified_diff,
        "original_hash": hash_content(original_lines),
        "patched_hash": hash_content(patched_lines),
        "fault_line": fault_line,
        "vuln_class": args.vuln_class,
        "feedback_parsed": bool(trace_content and "PREVIOUS REPAIR ITERATION FAILURE DIAGNOSTICS" in trace_content),
        "applied": args.apply,
    }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
