#!/usr/bin/env python3
"""
Standalone CLI query helper for ARTEX's local swisskyrepo/PayloadsAllTheThings checkout.
Supports category discovery, ranked markdown/section search, Intruder/Intruders wordlist
enumeration, and bounded file reads without loading the entire repository into memory.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

WORDLIST_EXTS = {".txt", ".lst", ".fuzz"}
SKIP_DIRS = {".git", ".github"}


def resolve_patt_dir(explicit: Optional[str] = None) -> Path:
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env_dir = os.environ.get("ARTEX_PATT_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend([
        Path("/app/data/payloadsallthethings"),
        Path("./data/payloadsallthethings"),
        Path(__file__).resolve().parents[3] / "data" / "payloadsallthethings",
    ])
    for cand in candidates:
        if cand.is_dir():
            return cand
    return candidates[0] if explicit else Path("/app/data/payloadsallthethings")


def is_wordlist_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    if "/intruder/" in low or "/intruders/" in low or low.startswith(("intruder/", "intruders/")):
        return True
    return Path(low).suffix in WORDLIST_EXTS


def split_sections(text: str, fallback: str) -> List[Dict[str, str]]:
    lines = text.replace("\r\n", "\n").split("\n")
    sections: List[Dict[str, str]] = []
    heading = fallback
    buf: List[str] = []
    in_fence = False

    def flush() -> None:
        nonlocal buf
        body = "\n".join(buf).strip()
        if body:
            sections.append({"heading": heading, "body": body})
        buf = []

    for line in lines:
        s = line.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
        if not in_fence and (s.startswith("# ") or s.startswith("## ") or s.startswith("### ")):
            flush()
            heading = s.lstrip("#").strip() or fallback
            continue
        buf.append(line)
    flush()
    if not sections and text.strip():
        sections.append({"heading": fallback, "body": text.strip()})
    return sections


def tokenize(query: str) -> List[str]:
    parts = re.split(r"[\s,|/:]+", query.lower().strip())
    out: List[str] = []
    seen = set()
    for p in parts:
        if len(p) >= 2 and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def search_corpus(
    root: Path,
    query: str = "",
    category: str = "",
    wordlists_only: bool = False,
    limit: int = 12,
) -> List[Dict]:
    if not root.is_dir():
        raise FileNotFoundError(f"PayloadsAllTheThings directory not found: {root}")

    q = query.lower().strip()
    cat_filter = category.lower().strip()
    tokens = tokenize(q)
    hits: List[Dict] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            fpath = Path(dirpath) / fname
            rel_posix = fpath.relative_to(root).as_posix()
            parts = rel_posix.split("/")
            top_cat = parts[0] if len(parts) > 1 else "_Root"
            if cat_filter and cat_filter not in top_cat.lower():
                continue

            wl = is_wordlist_path(rel_posix)
            if wordlists_only and not wl:
                continue

            try:
                if fpath.stat().st_size > 2 * 1024 * 1024:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            if wl:
                lines = [ln for ln in content.replace("\r\n", "\n").split("\n") if ln.strip()]
                preview = "\n".join(lines[:12])
                score = _score(top_cat, fname, rel_posix, preview, q, tokens)
                if q and score == 0:
                    continue
                hits.append({
                    "category": top_cat,
                    "rel_path": rel_posix,
                    "section": fname,
                    "is_wordlist": True,
                    "line_count": len(lines),
                    "score": score if q else 1,
                    "snippet": preview[:420],
                })
                continue

            if Path(fname).suffix.lower() not in {".md", ".markdown"}:
                continue

            for sec in split_sections(content, fname):
                score = _score(top_cat, sec["heading"], rel_posix, sec["body"], q, tokens)
                if q and score == 0:
                    continue
                hits.append({
                    "category": top_cat,
                    "rel_path": rel_posix,
                    "section": sec["heading"],
                    "is_wordlist": False,
                    "line_count": sec["body"].count("\n") + 1,
                    "score": score if q else 1,
                    "snippet": _snippet(sec["body"], tokens, 420),
                })

    hits.sort(key=lambda h: (-h["score"], h["rel_path"], h["section"]))
    return hits[: max(1, min(limit, 50))]


def _score(cat: str, sec: str, rel_posix: str, body: str, q: str, tokens: List[str]) -> int:
    if not q:
        return 1
    cat_l, sec_l, path_l, body_l = cat.lower(), sec.lower(), rel_posix.lower(), body.lower()
    score = 0
    if q in cat_l:
        score += 40
    if q in sec_l:
        score += 35
    if q in path_l:
        score += 20
    if q in body_l:
        score += 25
    matched = 0
    for tok in tokens:
        hit = False
        if tok in cat_l:
            score += 18
            hit = True
        if tok in sec_l:
            score += 14
            hit = True
        if tok in path_l:
            score += 10
            hit = True
        if tok in body_l:
            score += 8
            hit = True
        if hit:
            matched += 1
    if len(tokens) > 1 and matched == len(tokens):
        score += 20
    if tokens and matched == 0 and q not in body_l and q not in cat_l:
        return 0
    return score


def _snippet(body: str, tokens: List[str], limit: int) -> str:
    txt = body.strip()
    if len(txt) <= limit:
        return txt
    low = txt.lower()
    pos = -1
    for tok in tokens:
        idx = low.find(tok)
        if idx >= 0 and (pos == -1 or idx < pos):
            pos = idx
    if pos <= 80:
        return txt[:limit] + "\n..."
    start = max(0, pos - 80)
    return "..." + txt[start : start + limit] + "\n..."


def read_file_window(root: Path, rel_path: str, start: int = 1, lines: int = 200) -> Dict:
    root_real = root.resolve()
    target = (root_real / rel_path.lstrip("/")).resolve()
    try:
        rel_check = target.relative_to(root_real)
    except ValueError as exc:
        raise ValueError(f"path escapes root: {rel_path}") from exc
    if not target.is_file():
        raise FileNotFoundError(f"not a file: {rel_path}")
    raw = target.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").split("\n")
    s_idx = max(1, start)
    n_lines = max(1, min(lines, 1000))
    chunk = raw[s_idx - 1 : s_idx - 1 + n_lines]
    return {
        "rel_path": rel_check.as_posix(),
        "start_line": s_idx,
        "end_line": s_idx + len(chunk) - 1 if chunk else s_idx - 1,
        "total_lines": len(raw),
        "content": "\n".join(chunk),
    }


def list_categories(root: Path) -> List[Dict]:
    if not root.is_dir():
        raise FileNotFoundError(f"PayloadsAllTheThings directory not found: {root}")
    cats = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        md_count = 0
        wl_count = 0
        for dp, _, fns in os.walk(entry):
            for fn in fns:
                rel = (Path(dp) / fn).relative_to(root).as_posix()
                if is_wordlist_path(rel):
                    wl_count += 1
                elif fn.lower().endswith(".md"):
                    md_count += 1
        if md_count or wl_count:
            cats.append({"category": entry.name, "markdown_files": md_count, "wordlists": wl_count})
    return cats


def main() -> int:
    ap = argparse.ArgumentParser(description="Query local PayloadsAllTheThings corpus")
    ap.add_argument("--dir", default="", help="Override PayloadsAllTheThings root directory")
    ap.add_argument("--categories", action="store_true", help="List top-level attack categories")
    ap.add_argument("--query", "-q", default="", help="Search keywords across headings/payloads")
    ap.add_argument("--category", "-c", default="", help="Filter by category substring or slug")
    ap.add_argument("--wordlists", "-w", action="store_true", help="Search/list Intruder wordlists only")
    ap.add_argument("--file", "-f", default="", help="Read line window from relative path")
    ap.add_argument("--start", type=int, default=1, help="1-based start line for --file")
    ap.add_argument("--lines", type=int, default=200, help="Max lines for --file (max 1000)")
    ap.add_argument("--limit", type=int, default=12, help="Max hits (max 50)")
    ap.add_argument("--json", action="store_true", help="Output JSON")
    args = ap.parse_args()

    root = resolve_patt_dir(args.dir or None)
    try:
        if args.file:
            res = read_file_window(root, args.file, args.start, args.lines)
        elif args.categories:
            res = {"dir": str(root), "categories": list_categories(root)}
        else:
            hits = search_corpus(root, args.query, args.category, args.wordlists, args.limit)
            res = {"dir": str(root), "count": len(hits), "hits": hits}
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    if args.json or args.file or args.categories:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        for i, h in enumerate(res["hits"], 1):
            kind = "WORDLIST" if h["is_wordlist"] else "DOC"
            print(f"[{i}] ({kind} score={h['score']}) {h['category']} | {h['rel_path']} :: {h['section']}")
            if h.get("snippet"):
                print(h["snippet"])
            print("-" * 60)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
