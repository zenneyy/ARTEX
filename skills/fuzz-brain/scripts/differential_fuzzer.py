#!/usr/bin/env python3
"""
differential_fuzzer.py - Cross-Binary Differential Patch Fuzzer
===============================================================
Part of the ARTEX Cyber Reasoning System (Trail of Bits Buttercup Benchmark).

Features:
  1. Simultaneously executes unpatched and patched binaries against a shared mutation corpus.
  2. Detects Regression Crashes: patched binary crashes on inputs where unpatched succeeded.
  3. Detects Incomplete Fixes: mutated seeds re-trigger original vulnerability on patched binary.
  4. Detects Behavioral Divergence: exit codes or outputs diverge unexpectedly on benign inputs.
  5. Emits structured JSON DifferentialReport for automated CRS remediation gating.
"""

import sys
import os
import subprocess
import json
import random
import argparse
import time
import shlex
import tempfile
import urllib.request
import urllib.error
import urllib.parse
from typing import List, Dict, Any, Tuple, Optional


def _load_artex_guard():
    cands = []
    sd = (os.environ.get("ARTEX_SKILL_DIR") or "").strip()
    if sd:
        cands.append(os.path.join(sd, "_common"))
    cur = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        cands.append(os.path.join(cur, "_common"))
        cands.append(os.path.join(cur, "skills", "_common"))
        cur = os.path.dirname(cur)
    for p in cands:
        if os.path.isfile(os.path.join(p, "artex_guard.py")):
            if p not in sys.path:
                sys.path.insert(0, p)
            import artex_guard
            if hasattr(artex_guard, "install_urllib_guard"):
                artex_guard.install_urllib_guard()
            return artex_guard
    raise ImportError("artex_guard module not found; refusing fail-open HTTP execution")


_GUARD = None


def _scale_timeout(base_sec: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    if not raw:
        return base_sec
    try:
        return max(0.2, float(base_sec) * max(0.1, float(raw)))
    except ValueError:
        return base_sec


def _resolve_cap(default: int) -> int:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return default
    try:
        return max(0, int(raw))
    except ValueError:
        return default


def mutate_input(data: bytes) -> bytes:
    """Applies smart mutation operators (boundary values, bitflips, byte additions)."""
    if not data:
        data = b"A" * 16

    mutated = bytearray(data)
    op = random.randint(0, 5)

    if op == 0 and len(mutated) > 0:
        # Bitflip
        pos = random.randint(0, len(mutated) - 1)
        bit = 1 << random.randint(0, 7)
        mutated[pos] ^= bit
    elif op == 1 and len(mutated) > 0:
        # Boundary byte injection
        pos = random.randint(0, len(mutated) - 1)
        mutated[pos] = random.choice([0x00, 0xFF, 0x7F, 0x80, 0x0A, 0x00])
    elif op == 2:
        # Numeric edge cases injection
        edge_bytes = random.choice([
            b"\x00\x00\x00\x00",
            b"\xff\xff\xff\xff",
            b"\x7f\xff\xff\xff",
            b"\x80\x00\x00\x00",
            b"%s%s%s%s%n",
            b"-1",
            b"2147483647",
            b"4294967295",
        ])
        pos = random.randint(0, len(mutated))
        mutated[pos:pos] = edge_bytes
    elif op == 3 and len(mutated) > 4:
        # Truncate
        cut = random.randint(1, len(mutated) - 1)
        mutated = mutated[:cut]
    elif op == 4:
        # Duplicate block
        block = mutated[:min(len(mutated), 32)]
        mutated.extend(block * 2)
    else:
        # Byte overwrite
        if len(mutated) > 0:
            pos = random.randint(0, len(mutated) - 1)
            mutated[pos] = random.randint(0, 255)

    return bytes(mutated)


_CRASH_MARKERS = (
    b"AddressSanitizer",
    b"MemorySanitizer",
    b"ThreadSanitizer",
    b"UndefinedBehaviorSanitizer",
    b"runtime error:",
    b"DEADLYSIGNAL",
    b"Segmentation fault",
    b"Assertion",
    b"Aborted",
    b"panic:",
    b"Fatal error",
)


def _is_crash_status(code: int, stdout_b: bytes, stderr_b: bytes) -> bool:
    combined = (stderr_b or b"") + b"\n" + (stdout_b or b"")
    if any(m in combined for m in _CRASH_MARKERS):
        return True
    if code < 0 or code >= 128:
        return True
    if sys.platform == "win32" and (code & 0xC0000000) == 0xC0000000:
        return True
    return False


def run_target(binary_path: str, input_bytes: bytes, timeout_sec: float, mode: str = "stdin", cli_args_template: str = "") -> Tuple[int, bytes, bytes, bool]:
    """Runs a target binary in stdin, cli_arg, or file mode. Returns (exit_code, stdout, stderr, is_crash)."""
    tmp_path = ""
    posix_split = os.name != "nt"
    eff_timeout = _scale_timeout(timeout_sec)
    try:
        if mode == "cli_arg":
            arg_str = input_bytes.decode("utf-8", errors="replace").replace("\x00", "")[:2048]
            if cli_args_template:
                parts = [p.strip('"') if not posix_split else p for p in shlex.split(cli_args_template, posix=posix_split)]
                parts = [p.replace("{input}", arg_str) for p in parts]
            else:
                parts = [arg_str]
            proc = subprocess.run([binary_path] + parts, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=eff_timeout)
        elif mode == "file":
            fd, tmp_path = tempfile.mkstemp(prefix="artex_dfuzz_")
            os.write(fd, input_bytes)
            os.close(fd)
            if cli_args_template:
                parts = [p.strip('"') if not posix_split else p for p in shlex.split(cli_args_template, posix=posix_split)]
                parts = [p.replace("{file}", tmp_path) for p in parts]
            else:
                parts = [tmp_path]
            proc = subprocess.run([binary_path] + parts, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=eff_timeout)
        else:
            proc = subprocess.run(
                [binary_path],
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=eff_timeout
            )
        is_crash = _is_crash_status(proc.returncode, proc.stdout, proc.stderr)
        return proc.returncode, proc.stdout, proc.stderr, is_crash
    except subprocess.TimeoutExpired:
        return -999, b"", b"TIMEOUT", False
    except Exception as e:
        return -998, b"", str(e).encode("utf-8", errors="replace"), False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except Exception:
                pass


def run_http_target(base_url: str, input_bytes: bytes, timeout_sec: float, method: str = "POST", headers: Optional[Dict[str, str]] = None) -> Tuple[int, bytes, bytes, bool]:
    """Runs an HTTP differential probe with mandatory SSRF/ProgramProfile guard loaded."""
    global _GUARD
    if _GUARD is None:
        _GUARD = _load_artex_guard()
    payload_str = input_bytes.decode("utf-8", errors="replace")
    m = (method or "POST").upper()
    url = base_url
    data = None
    if m in ("GET", "HEAD", "DELETE"):
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}input={urllib.parse.quote_plus(payload_str[:512])}"
    else:
        data = input_bytes[:65536]
    try:
        _GUARD.wait_target_guard(url)
        _GUARD.enforce_program_profile(url, method=m)
        _GUARD.check_ssrf_url(url)
    except ValueError as guard_err:
        return -996, b"", str(guard_err).encode("utf-8", errors="replace"), False
    hdrs = dict(headers or {})
    hdrs.setdefault("User-Agent", _GUARD.default_user_agent())
    req = urllib.request.Request(url, data=data, headers=hdrs, method=m)
    eff_timeout = _scale_timeout(timeout_sec)
    try:
        with _GUARD.guarded_urlopen(req, timeout=eff_timeout) as resp:
            body = resp.read(65536)
            err_sig = any(tok in body for tok in (b"Traceback", b"SQLSTATE", b"SyntaxError", b"NullPointerException", b"panic:"))
            return int(getattr(resp, "status", 200)), body, b"", err_sig
    except urllib.error.HTTPError as he:
        body = b""
        try:
            body = he.read(65536)
        except Exception:
            pass
        is_5xx = int(he.code) >= 500
        return int(he.code), body, f"HTTP {he.code}".encode("utf-8"), is_5xx
    except Exception as exc:
        return -997, b"", str(exc).encode("utf-8", errors="replace"), False


def run_differential_fuzz(
    unpatched: str,
    patched: str,
    seeds: List[bytes],
    max_inputs: int = 50,
    timeout_sec: float = 2.0,
    out_dir: str = "./fuzz_workspace",
    mode: str = "stdin",
    cli_args_template: str = "",
    unpatched_url: str = "",
    patched_url: str = "",
    method: str = "POST",
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    Executes cross-target differential patch fuzzing across stdin, cli_arg, file, or http modes.
    """
    start_time = time.time()
    regression_seeds = []
    incomplete_fix_seeds = []
    divergence_details = []
    divergence_count = 0

    os.makedirs(out_dir, exist_ok=True)
    mode = (mode or "stdin").strip().lower()

    # Initial test with base seeds
    pool = list(seeds) if seeds else [b"test\n", b"A" * 64, b"\x00" * 32]

    max_details = _resolve_cap(25)
    max_pool = _resolve_cap(200)

    def _eval_pair(cur_seed: bytes, idx: int):
        nonlocal divergence_count
        if mode == "http":
            u_code, u_out, u_err, u_bad = run_http_target(unpatched_url, cur_seed, timeout_sec, method, headers)
            p_code, p_out, p_err, p_bad = run_http_target(patched_url, cur_seed, timeout_sec, method, headers)
            if u_code == -996 or p_code == -996:
                raise ValueError((p_err or u_err).decode("utf-8", errors="replace"))
            u_ok = (200 <= u_code < 400) and not u_bad
            p_fail = (p_code >= 500 or p_bad)
            if u_ok and p_fail:
                reg_path = os.path.join(out_dir, f"regression_seed_{idx}.bin")
                with open(reg_path, "wb") as f:
                    f.write(cur_seed)
                regression_seeds.append(reg_path)
            if u_bad and p_bad:
                inc_path = os.path.join(out_dir, f"incomplete_fix_seed_{idx}.bin")
                with open(inc_path, "wb") as f:
                    f.write(cur_seed)
                incomplete_fix_seeds.append(inc_path)
            if u_code != p_code or (u_ok and not (200 <= p_code < 400)):
                divergence_count += 1
                if max_details == 0 or len(divergence_details) < max_details:
                    divergence_details.append(f"seed#{idx}: unpatched={u_code} vs patched={p_code}")
            return

        u_code, u_out, u_err, u_crash = run_target(unpatched, cur_seed, timeout_sec, mode=mode, cli_args_template=cli_args_template)
        p_code, p_out, p_err, p_crash = run_target(patched, cur_seed, timeout_sec, mode=mode, cli_args_template=cli_args_template)

        # Check for regression: unpatched passed (code 0), but patched crashed or exited non-zero
        if u_code == 0 and not u_crash and (p_code != 0 or p_crash):
            reg_path = os.path.join(out_dir, f"regression_seed_{idx}.bin")
            with open(reg_path, "wb") as f:
                f.write(cur_seed)
            regression_seeds.append(reg_path)

        # Check for incomplete fix: both triggered crash/sanitizer/fatal exit
        both_crashed = u_crash and p_crash
        if both_crashed:
            inc_path = os.path.join(out_dir, f"incomplete_fix_seed_{idx}.bin")
            with open(inc_path, "wb") as f:
                f.write(cur_seed)
            incomplete_fix_seeds.append(inc_path)

        # Check for non-crashing behavioral divergence across all modes
        if (u_code == 0 and p_code != 0 and not p_crash) or (u_code == 0 and p_code == 0 and u_out != p_out):
            divergence_count += 1
            if max_details == 0 or len(divergence_details) < max_details:
                divergence_details.append(f"seed#{idx}: exit({u_code} vs {p_code}) len({len(u_out)} vs {len(p_out)})")

    inputs_tested = 0
    for cur_seed in pool[:]:
        if inputs_tested >= max_inputs:
            break
        inputs_tested += 1
        _eval_pair(cur_seed, inputs_tested)

    # Mutate seeds up to max_inputs
    while inputs_tested < max_inputs:
        base = random.choice(pool)
        mutated = mutate_input(base)
        if max_pool == 0 or len(pool) < max_pool:
            pool.append(mutated)
        inputs_tested += 1
        _eval_pair(mutated, inputs_tested)

    elapsed = round(time.time() - start_time, 3)

    return {
        "status": "success",
        "mode": mode,
        "total_inputs_tested": inputs_tested,
        "regression_detected": len(regression_seeds) > 0,
        "incomplete_fix_detected": len(incomplete_fix_seeds) > 0,
        "divergence_count": divergence_count,
        "regression_seeds": regression_seeds,
        "incomplete_fix_seeds": incomplete_fix_seeds,
        "divergence_details": divergence_details,
        "execution_time_sec": elapsed
    }


def main():
    parser = argparse.ArgumentParser(description="ARTEX Differential Patch Fuzzer")
    parser.add_argument("--mode", default="stdin", choices=["stdin", "cli_arg", "file", "http"], help="Differential execution mode")
    parser.add_argument("--unpatched", default="", help="Path to unpatched target binary")
    parser.add_argument("--patched", default="", help="Path to patched target binary")
    parser.add_argument("--unpatched-url", default="", help="URL to unpatched HTTP target")
    parser.add_argument("--patched-url", default="", help="URL to patched HTTP target")
    parser.add_argument("--method", default="POST", help="HTTP method when mode=http")
    parser.add_argument("--headers-json", default="", help="Optional JSON headers for mode=http")
    parser.add_argument("--cli-args-template", default="", help="CLI args template using {input} or {file}")
    parser.add_argument("--corpus-dir", help="Directory containing initial seeds")
    parser.add_argument("--pov-seed", help="Path to initial PoV crash seed")
    parser.add_argument("--max-inputs", type=int, default=50, help="Max mutated inputs to test")
    parser.add_argument("--timeout", type=float, default=2.0, help="Per-execution timeout in seconds")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Directory to save regression seeds")
    args = parser.parse_args()

    if args.mode == "http":
        if not args.unpatched_url or not args.patched_url:
            parser.error("--unpatched-url and --patched-url are required for mode=http")
    else:
        if not args.unpatched or not args.patched:
            parser.error("--unpatched and --patched are required for binary/cli/file modes")

    hdrs = None
    if args.headers_json:
        try:
            hdrs = json.loads(args.headers_json)
        except Exception:
            hdrs = None

    seeds = []
    if args.pov_seed and os.path.isfile(args.pov_seed):
        with open(args.pov_seed, "rb") as f:
            seeds.append(f.read())

    if args.corpus_dir and os.path.isdir(args.corpus_dir):
        for fname in os.listdir(args.corpus_dir):
            fpath = os.path.join(args.corpus_dir, fname)
            if os.path.isfile(fpath) and not fname.endswith(".txt"):
                try:
                    with open(fpath, "rb") as f:
                        seeds.append(f.read())
                except Exception:
                    pass

    report = run_differential_fuzz(
        unpatched=args.unpatched,
        patched=args.patched,
        seeds=seeds,
        max_inputs=args.max_inputs,
        timeout_sec=args.timeout,
        out_dir=args.out_dir,
        mode=args.mode,
        cli_args_template=args.cli_args_template,
        unpatched_url=args.unpatched_url,
        patched_url=args.patched_url,
        method=args.method,
        headers=hdrs,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
