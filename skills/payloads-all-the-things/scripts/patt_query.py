#!/usr/bin/env python3
"""
Standalone CLI query helper for ARTEX's local swisskyrepo/PayloadsAllTheThings checkout.
Supports category discovery, mtime-invalidated disk/JSON indexing, ranked markdown/section
search, Intruder/Intruders wordlist enumeration, and bounded or unlimited file reads.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

WORDLIST_EXTS = {".txt", ".lst", ".fuzz"}
SKIP_DIRS = {".git", ".github"}
INDEX_SCHEMA_VERSION = 1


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


def _index_file_path(root: Path) -> Path:
    explicit = (os.environ.get("ARTEX_PATT_INDEX_PATH") or "").strip()
    if explicit:
        return Path(explicit)
    cache_home = (os.environ.get("XDG_CACHE_HOME") or "").strip()
    if cache_home:
        base_dir = Path(cache_home) / "artex"
    else:
        base_dir = Path(tempfile.gettempdir()) / "artex_cache"
    digest = hashlib.sha256(str(root.resolve()).encode("utf-8", errors="replace")).hexdigest()[:16]
    return base_dir / f"patt_index_{digest}.json"


def _load_or_refresh_index(root: Path) -> Dict[str, Dict]:
    """Load disk JSON index and refresh only files whose (mtime_ns, size) changed."""
    idx_path = _index_file_path(root)
    cached_files: Dict[str, Dict] = {}
    if idx_path.is_file():
        try:
            doc = json.loads(idx_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(doc, dict) and doc.get("version") == INDEX_SCHEMA_VERSION and isinstance(doc.get("files"), dict):
                cached_files = doc["files"]
        except Exception:
            cached_files = {}

    next_files: Dict[str, Dict] = {}
    dirty = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            fpath = Path(dirpath) / fname
            rel_posix = fpath.relative_to(root).as_posix()
            wl = is_wordlist_path(rel_posix)
            if not wl and Path(fname).suffix.lower() not in {".md", ".markdown"}:
                continue
            try:
                st = fpath.stat()
            except OSError:
                continue
            if st.st_size > 2 * 1024 * 1024:
                continue
            mtime_ns = getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000))
            size = int(st.st_size)

            prev = cached_files.get(rel_posix)
            if isinstance(prev, dict) and prev.get("mtime_ns") == mtime_ns and prev.get("size") == size:
                next_files[rel_posix] = prev
                continue

            dirty = True
            try:
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            parts = rel_posix.split("/")
            top_cat = parts[0] if len(parts) > 1 else "_Root"
            if wl:
                lines = [ln for ln in content.replace("\r\n", "\n").split("\n") if ln.strip()]
                preview = "\n".join(lines[:12])
                next_files[rel_posix] = {
                    "mtime_ns": mtime_ns,
                    "size": size,
                    "category": top_cat,
                    "fname": fname,
                    "is_wordlist": True,
                    "line_count": len(lines),
                    "preview": preview,
                }
            else:
                secs = []
                for sec in split_sections(content, fname):
                    secs.append({
                        "heading": sec["heading"],
                        "body": sec["body"],
                        "line_count": sec["body"].count("\n") + 1,
                    })
                next_files[rel_posix] = {
                    "mtime_ns": mtime_ns,
                    "size": size,
                    "category": top_cat,
                    "fname": fname,
                    "is_wordlist": False,
                    "sections": secs,
                }

    if len(next_files) != len(cached_files):
        dirty = True

    if dirty:
        try:
            idx_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".patt_idx_", dir=str(idx_path.parent))
            with os.fdopen(fd, "w", encoding="utf-8") as tf:
                json.dump({"version": INDEX_SCHEMA_VERSION, "root": str(root.resolve()), "files": next_files}, tf, ensure_ascii=False)
            os.replace(tmp_name, idx_path)
        except OSError:
            pass

    return next_files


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

    indexed_files = _load_or_refresh_index(root)
    for rel_posix in sorted(indexed_files):
        entry = indexed_files[rel_posix]
        top_cat = entry["category"]
        if cat_filter and cat_filter not in top_cat.lower():
            continue

        wl = bool(entry.get("is_wordlist"))
        if wordlists_only and not wl:
            continue

        if wl:
            preview = entry.get("preview") or ""
            fname = entry.get("fname") or Path(rel_posix).name
            score = _score(top_cat, fname, rel_posix, preview, q, tokens)
            if q and score == 0:
                continue
            hits.append({
                "category": top_cat,
                "rel_path": rel_posix,
                "section": fname,
                "is_wordlist": True,
                "line_count": int(entry.get("line_count") or 0),
                "score": score if q else 1,
                "snippet": preview[:420],
            })
            continue

        for sec in (entry.get("sections") or []):
            score = _score(top_cat, sec["heading"], rel_posix, sec["body"], q, tokens)
            if q and score == 0:
                continue
            hits.append({
                "category": top_cat,
                "rel_path": rel_posix,
                "section": sec["heading"],
                "is_wordlist": False,
                "line_count": int(sec.get("line_count") or 1),
                "score": score if q else 1,
                "snippet": _snippet(sec["body"], tokens, 420),
            })

    hits.sort(key=lambda h: (-h["score"], h["rel_path"], h["section"]))
    if limit <= 0:
        return hits
    return hits[:limit]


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
    if limit <= 0 or len(txt) <= limit:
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
    chunk = raw[s_idx - 1 :] if lines <= 0 else raw[s_idx - 1 : s_idx - 1 + lines]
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
    indexed = _load_or_refresh_index(root)
    counts: Dict[str, Dict[str, int]] = {}
    for entry in indexed.values():
        cat = entry["category"]
        if cat == "_Root":
            continue
        bucket = counts.setdefault(cat, {"markdown_files": 0, "wordlists": 0})
        if entry.get("is_wordlist"):
            bucket["wordlists"] += 1
        else:
            bucket["markdown_files"] += 1
    return [
        {"category": cat, "markdown_files": counts[cat]["markdown_files"], "wordlists": counts[cat]["wordlists"]}
        for cat in sorted(counts, key=str.lower)
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description="Query local PayloadsAllTheThings corpus")
    ap.add_argument("--dir", default="", help="Override PayloadsAllTheThings root directory")
    ap.add_argument("--categories", action="store_true", help="List top-level attack categories")
    ap.add_argument("--query", "-q", default="", help="Search keywords across headings/payloads")
    ap.add_argument("--category", "-c", default="", help="Filter by category substring or slug")
    ap.add_argument("--wordlists", "-w", action="store_true", help="Search/list Intruder wordlists only")
    ap.add_argument("--file", "-f", default="", help="Read line window from relative path")
    ap.add_argument("--start", type=int, default=1, help="1-based start line for --file")
    ap.add_argument("--lines", type=int, default=200, help="Max lines for --file (0 = unlimited)")
    ap.add_argument("--limit", type=int, default=12, help="Max hits (0 = unlimited)")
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
