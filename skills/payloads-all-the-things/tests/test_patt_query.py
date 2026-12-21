import json
import subprocess
import sys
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

    res = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(root), "--query", "ontoggle", "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    data = json.loads(res.stdout)
    assert data["count"] >= 1
    assert data["hits"][0]["category"] == "XSS Injection"

    wl = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(root), "--wordlists", "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    wl_data = json.loads(wl.stdout)
    assert wl_data["count"] == 1
    assert wl_data["hits"][0]["rel_path"] == "XSS Injection/Intruders/bypass.txt"

    fview = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(root), "--file", "XSS Injection/README.md", "--start", "1", "--lines", "10", "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    fv = json.loads(fview.stdout)
    assert "SVG Filter Bypass" in fv["content"]
