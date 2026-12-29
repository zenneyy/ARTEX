#!/usr/bin/env python3
"""
vfs_patch_engine.py - Autonomous Unified Diff Multi-Hunk Patch Engine
=====================================================================
Part of the ARTEX Cyber Reasoning System (Theori RoboDuck Benchmark).

Features:
  1. Multi-file, multi-hunk unified diff parsing and validation.
  2. Fuzzy context matching and drift offset correction (0-3+ lines).
  3. Pre-flight application validation (dry-run conflict detection).
  4. Inversion and reverse diff generation for atomic rollbacks (including added-file deletion).
  5. CRLF / file-mode preservation and JSON output for seamless Go VFS Transaction Manager integration.
"""

import argparse
import json
import os
import re
import shutil
import sys
from typing import Any, Dict, List, Optional, Tuple


def parse_unified_diff(diff_text: str) -> List[Dict[str, Any]]:
    """Parses a unified diff string into a list of file patch descriptors."""
    patches = []
    lines = diff_text.splitlines()

    current_patch = None
    current_hunk = None

    def clean_path(p: str) -> str:
        p = p.strip()
        if p.startswith("a/") or p.startswith("b/"):
            p = p[2:]
        if p == "/dev/null":
            return ""
        if "\t" in p:
            p = p.split("\t")[0].strip()
        return p

    for line in lines:
        if line.startswith("diff --git "):
            if current_hunk and current_patch:
                current_patch["hunks"].append(current_hunk)
                current_hunk = None
            if current_patch:
                patches.append(current_patch)
            current_patch = {"old_path": "", "new_path": "", "hunks": [], "is_new": False, "is_delete": False}
            continue

        if line.startswith("--- "):
            if current_hunk and current_patch:
                current_patch["hunks"].append(current_hunk)
                current_hunk = None
            if not current_patch:
                current_patch = {"old_path": "", "new_path": "", "hunks": [], "is_new": False, "is_delete": False}
            elif current_patch.get("hunks") and current_patch.get("new_path"):
                patches.append(current_patch)
                current_patch = {"old_path": "", "new_path": "", "hunks": [], "is_new": False, "is_delete": False}

            raw_p = line[4:].strip()
            current_patch["old_path"] = clean_path(raw_p)
            if not current_patch["old_path"]:
                current_patch["is_new"] = True
            continue

        if line.startswith("+++ "):
            if not current_patch:
                current_patch = {"old_path": "", "new_path": "", "hunks": [], "is_new": False, "is_delete": False}
            raw_p = line[4:].strip()
            current_patch["new_path"] = clean_path(raw_p)
            if not current_patch["new_path"]:
                current_patch["is_delete"] = True
            continue

        if line.startswith("@@"):
            if current_hunk and current_patch:
                current_patch["hunks"].append(current_hunk)
            if not current_patch:
                current_patch = {"old_path": "target", "new_path": "target", "hunks": [], "is_new": False, "is_delete": False}

            m = re.match(r"^@@\s*-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s*@@(.*)$", line)
            if m:
                old_start = int(m.group(1))
                old_count = int(m.group(2)) if m.group(2) else 1
                new_start = int(m.group(3))
                new_count = int(m.group(4)) if m.group(4) else 1
                heading = m.group(5).strip()
                current_hunk = {
                    "old_start": old_start,
                    "old_count": old_count,
                    "new_start": new_start,
                    "new_count": new_count,
                    "heading": heading,
                    "lines": [],
                }
            continue

        if current_hunk is not None:
            if line.startswith(" ") or line.startswith("+") or line.startswith("-"):
                current_hunk["lines"].append(line)
            elif line == "":
                current_hunk["lines"].append(" ")
            elif line.startswith("\\ No newline at end of file"):
                continue

    if current_hunk and current_patch:
        current_patch["hunks"].append(current_hunk)
    if current_patch and (current_patch["hunks"] or current_patch["old_path"] or current_patch["new_path"]):
        patches.append(current_patch)

    return patches


def apply_patch_lines(orig_lines: List[str], hunks: List[Dict[str, Any]], max_fuzz: int = 3) -> Tuple[bool, List[str], List[Dict[str, Any]], Optional[str]]:
    """Applies hunks to orig_lines with fuzzy context matching."""
    cur_lines = list(orig_lines)
    reports = []
    accumulated_delta = 0

    for idx, hunk in enumerate(hunks):
        match_lines = []
        replacement_lines = []

        for l in hunk["lines"]:
            if not l:
                continue
            prefix = l[0]
            text = l[1:]
            if prefix == " ":
                match_lines.append(text)
                replacement_lines.append(text)
            elif prefix == "-":
                match_lines.append(text)
            elif prefix == "+":
                replacement_lines.append(text)

        expected_idx = (hunk["old_start"] - 1) + accumulated_delta
        expected_idx = max(0, min(expected_idx, len(cur_lines)))

        best_idx = -1
        fuzz_used = 0

        def is_match(pos: int) -> bool:
            if pos < 0 or pos + len(match_lines) > len(cur_lines):
                return False
            for i, cand in enumerate(match_lines):
                if cur_lines[pos + i].rstrip("\r\n") != cand.rstrip("\r\n"):
                    return False
            return True

        if not match_lines:
            best_idx = expected_idx
        else:
            if is_match(expected_idx):
                best_idx = expected_idx
            else:
                for f in range(1, max_fuzz + 1):
                    if is_match(expected_idx - f):
                        best_idx = expected_idx - f
                        fuzz_used = f
                        break
                    if is_match(expected_idx + f):
                        best_idx = expected_idx + f
                        fuzz_used = f
                        break

        if best_idx == -1:
            err_msg = f"Hunk #{idx + 1} failed: context lines could not be located (fuzz {max_fuzz})"
            reports.append({"hunk_index": idx, "success": False, "error": err_msg})
            return False, orig_lines, reports, err_msg

        delete_count = len(match_lines)
        new_buf = cur_lines[:best_idx] + replacement_lines + cur_lines[best_idx + delete_count:]
        line_delta = len(replacement_lines) - delete_count
        accumulated_delta += line_delta

        reports.append({
            "hunk_index": idx,
            "success": True,
            "applied_at": best_idx + 1,
            "offset_delta": line_delta,
            "fuzz_used": fuzz_used,
        })
        cur_lines = new_buf

    return True, cur_lines, reports, None


def _write_preserving_eol(path: str, lines: List[str], eol: str, trailing_nl: bool, file_mode: Optional[int]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not lines:
        content = ""
    else:
        content = eol.join(line.rstrip("\r\n") for line in lines)
        if trailing_nl:
            content += eol
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(content)
    if file_mode is not None:
        try:
            os.chmod(path, file_mode)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description="ARTEX Multi-Hunk Patch Engine")
    parser.add_argument("--diff-file", help="Path to unified diff file")
    parser.add_argument("--target-dir", default=".", help="Base target directory for relative paths")
    parser.add_argument("--validate", action="store_true", help="Dry-run validation of diff application")
    parser.add_argument("--apply", action="store_true", help="Apply patch cleanly to disk")
    parser.add_argument("--revert", action="store_true", help="Revert previously applied patch")
    parser.add_argument("--fuzz", type=int, default=3, help="Max line drift fuzz tolerance")
    args = parser.parse_args()

    if args.diff_file:
        with open(args.diff_file, "r", encoding="utf-8", errors="replace", newline="") as f:
            diff_text = f.read()
    else:
        diff_text = sys.stdin.buffer.read().decode("utf-8", errors="replace")

    patches = parse_unified_diff(diff_text)
    if not patches:
        print(json.dumps({"status": "error", "message": "No valid patches found in unified diff input"}))
        sys.exit(1)

    result_files = []
    total_hunks = 0
    total_applied = 0
    all_success = True

    target_root = os.path.realpath(args.target_dir)
    for p in patches:
        rel_path = p["new_path"] or p["old_path"]
        if not rel_path or os.path.isabs(rel_path):
            print(json.dumps({"status": "error", "message": f"Rejected non-relative patch path: {rel_path}"}))
            sys.exit(1)
        abs_path = os.path.realpath(os.path.join(target_root, rel_path))
        try:
            common = os.path.commonpath([target_root, abs_path])
        except ValueError:
            common = ""
        if common != target_root:
            print(json.dumps({"status": "error", "message": f"Rejected path traversal outside target_dir: {rel_path}"}))
            sys.exit(1)
        total_hunks += len(p["hunks"])

        orig_lines: List[str] = []
        raw_orig = ""
        orig_mode: Optional[int] = None
        eol = "\r\n" if "\r\n" in diff_text else "\n"
        trailing_nl = True
        existed = os.path.exists(abs_path)
        if existed:
            orig_mode = os.stat(abs_path).st_mode
            with open(abs_path, "r", encoding="utf-8", errors="replace", newline="") as f:
                raw_orig = f.read()
            eol = "\r\n" if "\r\n" in raw_orig else "\n"
            trailing_nl = raw_orig.endswith(("\n", "\r")) if raw_orig else True
            orig_lines = raw_orig.splitlines()

        orig_hunks = p["hunks"]
        hunks = orig_hunks
        if args.revert:
            inv_hunks = []
            for h in orig_hunks:
                inv_lines = []
                for l in h["lines"]:
                    if l.startswith("+"):
                        inv_lines.append("-" + l[1:])
                    elif l.startswith("-"):
                        inv_lines.append("+" + l[1:])
                    else:
                        inv_lines.append(l)
                inv_hunks.append({
                    "old_start": h["new_start"],
                    "old_count": h["new_count"],
                    "new_start": h["old_start"],
                    "new_count": h["old_count"],
                    "lines": inv_lines,
                })
            hunks = inv_hunks

        success, new_lines, reports, err = apply_patch_lines(orig_lines, hunks, args.fuzz)
        if not success:
            all_success = False

        applied_count = sum(1 for r in reports if r.get("success"))
        total_applied += applied_count

        result_files.append({
            "path": rel_path,
            "success": success,
            "hunks_total": len(hunks),
            "hunks_applied": applied_count,
            "reports": reports,
            "error": err,
        })

        should_mutate = (args.apply or args.revert) and success and not args.validate
        if should_mutate:
            is_added_file_revert = args.revert and not new_lines and (
                p.get("is_new") or all(h.get("old_count", 1) == 0 for h in orig_hunks)
            )
            is_deleted_file_apply = args.apply and not args.revert and p.get("is_delete") and not new_lines

            if args.apply and not args.revert and existed:
                orig_backup = abs_path + ".orig"
                if not os.path.exists(orig_backup):
                    _write_preserving_eol(orig_backup, orig_lines, eol, trailing_nl, orig_mode)

            if is_added_file_revert or is_deleted_file_apply:
                if os.path.exists(abs_path):
                    os.remove(abs_path)
            else:
                _write_preserving_eol(abs_path, new_lines, eol, trailing_nl, orig_mode)

    output = {
        "status": "success" if all_success else "partial_failure",
        "total_patches": len(patches),
        "total_hunks": total_hunks,
        "hunks_applied": total_applied,
        "files": result_files,
    }
    print(json.dumps(output, indent=2))
    if not all_success:
        sys.exit(2)


if __name__ == "__main__":
    main()
