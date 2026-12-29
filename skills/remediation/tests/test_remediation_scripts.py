import json
import os
import subprocess
import sys
from pathlib import Path

REMED_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
PATCH_SYNTH = REMED_SCRIPTS / "patch_synthesizer.py"
VFS_PATCH = REMED_SCRIPTS / "vfs_patch_engine.py"


def test_vfs_patch_engine_crlf_and_added_file_revert(tmp_path: Path) -> None:
    target_file = tmp_path / "demo.c"
    target_file.write_bytes(b"int a = 1;\r\nint b = 2;\r\n")

    diff_file = tmp_path / "edit.diff"
    diff_file.write_text(
        "--- a/demo.c\n+++ b/demo.c\n@@ -1,2 +1,2 @@\n int a = 1;\n-int b = 2;\n+int b = 3;\n",
        encoding="utf-8",
    )
    subprocess.run(
        [sys.executable, str(VFS_PATCH), "--diff-file", str(diff_file), "--target-dir", str(tmp_path), "--apply"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert target_file.read_bytes() == b"int a = 1;\r\nint b = 3;\r\n"

    # Added-file apply and revert must delete the added file cleanly instead of leaving a 1-byte newline stub
    add_diff = tmp_path / "add.diff"
    add_diff.write_text(
        "--- /dev/null\n+++ b/added.txt\n@@ -0,0 +1,2 @@\n+hello\n+world\n",
        encoding="utf-8",
    )
    subprocess.run(
        [sys.executable, str(VFS_PATCH), "--diff-file", str(add_diff), "--target-dir", str(tmp_path), "--apply"],
        check=True,
        capture_output=True,
        text=True,
    )
    added = tmp_path / "added.txt"
    assert added.is_file()

    subprocess.run(
        [sys.executable, str(VFS_PATCH), "--diff-file", str(add_diff), "--target-dir", str(tmp_path), "--revert"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert not added.exists()


def test_patch_synthesizer_trace_extraction_and_apply_rollback(tmp_path: Path) -> None:
    src = tmp_path / "vuln.c"
    src.write_text(
        "#include <string.h>\nint copy_it(const char *in) {\n    char dst[16];\n    strcpy(dst, in);\n    return 0;\n}\n",
        encoding="utf-8",
    )
    trace = tmp_path / "asan.txt"
    trace.write_text("#0 0x401000 in copy_it C:\\work\\vuln.c:4\n", encoding="utf-8")
    out_dir = tmp_path / "out"

    res = subprocess.run(
        [
            sys.executable,
            str(PATCH_SYNTH),
            "--source-file",
            str(src),
            "--trace-file",
            str(trace),
            "--vuln-class",
            "stack-buffer-overflow",
            "--out-dir",
            str(out_dir),
            "--apply",
        ],
        check=True,
        capture_output=True,
        text=True,
        env=dict(os.environ, ARTEX_SKILL_DIR=str(Path(__file__).resolve().parents[2])),
    )
    payload = json.loads(res.stdout)
    assert payload["fault_line"] == 4
    assert "strlen(in) >= (size_t)(16)" in payload["unified_diff"]

    subprocess.run(
        [sys.executable, str(PATCH_SYNTH), "--source-file", str(src), "--rollback"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "ARTEX AST Bounds Check" not in src.read_text(encoding="utf-8")
