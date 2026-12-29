import json
import os
import subprocess
import sys
import time
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "patt_query.py"


def _seed_corpus(tmp_path: Path) -> Path:
    root = tmp_path / "patt"
    (root / "XSS Injection" / "Intruders").mkdir(parents=True)
    (root / "XSS Injection" / "README.md").write_text(
        "# XSS\n\n## SVG Filter Bypass\n`<details open ontoggle=confirm(1)>`\n",
        encoding="utf-8",
    )
    (root / "XSS Injection" / "Intruders" / "bypass.txt").write_text(
        "<details open ontoggle=confirm(1)>\n<input autofocus onfocus=confirm(1)>\n",
        encoding="utf-8",
    )
    return root


def test_patt_query_cli_search_and_wordlists(tmp_path: Path) -> None:
    root = _seed_corpus(tmp_path)
    idx_file = tmp_path / "patt_index.json"
    env = dict(os.environ, ARTEX_PATT_INDEX_PATH=str(idx_file))

    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(root), "--query", "ontoggle", "--json"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    data = json.loads(res.stdout)
    assert data["count"] >= 1
    assert data["hits"][0]["category"] == "XSS Injection"
    assert idx_file.is_file()

    # Modify file (bump mtime/size) and verify mtime-invalidated cache picks up new section
    time.sleep(0.02)
    (root / "XSS Injection" / "README.md").write_text(
        "# XSS\n\n## SVG Filter Bypass\n`<details open ontoggle=confirm(1)>`\n\n## Popover Gadget\n`popovertarget=x`\n",
        encoding="utf-8",
    )
    res2 = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(root), "--query", "popovertarget", "--json"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    data2 = json.loads(res2.stdout)
    assert data2["count"] >= 1
    assert data2["hits"][0]["section"] == "Popover Gadget"

    wl = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(root), "--wordlists", "--json"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    wl_data = json.loads(wl.stdout)
    assert wl_data["count"] == 1
    assert wl_data["hits"][0]["rel_path"] == "XSS Injection/Intruders/bypass.txt"

    fview = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(root), "--file", "XSS Injection/README.md", "--start", "1", "--lines", "10", "--json"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    fv = json.loads(fview.stdout)
    assert "SVG Filter Bypass" in fv["content"]


def test_patt_query_limit_zero_unlimited(tmp_path: Path) -> None:
    root = tmp_path / "patt_many"
    (root / "SQL Injection").mkdir(parents=True)
    sections = "\n\n".join(f"## Variant {i}\npayload_token_{i}" for i in range(60))
    (root / "SQL Injection" / "README.md").write_text(f"# SQLi\n\n{sections}\n", encoding="utf-8")

    env = dict(os.environ, ARTEX_PATT_INDEX_PATH=str(tmp_path / "idx.json"))
    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(root), "--query", "payload_token", "--limit", "0", "--json"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    data = json.loads(res.stdout)
    assert data["count"] == 60
