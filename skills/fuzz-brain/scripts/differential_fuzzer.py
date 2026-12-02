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
from typing import List, Dict, Any, Tuple, Optional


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


def run_target(binary_path: str, input_bytes: bytes, timeout_sec: float) -> Tuple[int, bytes, bytes, bool]:
    """Runs a single binary target with given input. Returns (exit_code, stdout, stderr, is_asan)."""
    try:
        proc = subprocess.run(
            [binary_path],
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_sec
        )
        is_asan = b"AddressSanitizer" in proc.stderr or b"runtime error:" in proc.stderr
        return proc.returncode, proc.stdout, proc.stderr, is_asan
    except subprocess.TimeoutExpired:
        return -999, b"", b"TIMEOUT", False
    except Exception as e:
        return -998, b"", str(e).encode(), False


def run_differential_fuzz(
    unpatched: str,
    patched: str,
    seeds: List[bytes],
    max_inputs: int = 50,
    timeout_sec: float = 2.0,
    out_dir: str = "./fuzz_workspace"
) -> Dict[str, Any]:
    """
    Executes cross-binary differential patch fuzzing.
    """
    start_time = time.time()
    regression_seeds = []
    incomplete_fix_seeds = []
    divergence_count = 0

    os.makedirs(out_dir, exist_ok=True)

    # Initial test with base seeds
    pool = list(seeds) if seeds else [b"test\n", b"A" * 64, b"\x00" * 32]

    inputs_tested = 0
    for cur_seed in pool[:]:
        if inputs_tested >= max_inputs:
            break

        # Test current seed
        u_code, u_out, u_err, u_asan = run_target(unpatched, cur_seed, timeout_sec)
        p_code, p_out, p_err, p_asan = run_target(patched, cur_seed, timeout_sec)
        inputs_tested += 1

        # Check for regression: unpatched passed (code 0), but patched crashed (code != 0 or ASan)
        if u_code == 0 and not u_asan and (p_code != 0 or p_asan):
            reg_path = os.path.join(out_dir, f"regression_seed_{inputs_tested}.bin")
            with open(reg_path, "wb") as f:
                f.write(cur_seed)
            regression_seeds.append(reg_path)

        # Check for incomplete fix: both crashed with ASan
        if u_asan and p_asan:
            inc_path = os.path.join(out_dir, f"incomplete_fix_seed_{inputs_tested}.bin")
            with open(inc_path, "wb") as f:
                f.write(cur_seed)
            incomplete_fix_seeds.append(inc_path)

        # Check for non-crashing behavioral divergence
        if u_code == 0 and p_code != 0 and not p_asan:
            divergence_count += 1

    # Mutate seeds up to max_inputs
    while inputs_tested < max_inputs:
        base = random.choice(pool)
        mutated = mutate_input(base)
        if len(pool) < 200:
            pool.append(mutated)

        u_code, u_out, u_err, u_asan = run_target(unpatched, mutated, timeout_sec)
        p_code, p_out, p_err, p_asan = run_target(patched, mutated, timeout_sec)
        inputs_tested += 1

        if u_code == 0 and not u_asan and (p_code != 0 or p_asan):
            reg_path = os.path.join(out_dir, f"regression_seed_{inputs_tested}.bin")
            with open(reg_path, "wb") as f:
                f.write(mutated)
            regression_seeds.append(reg_path)

        if u_asan and p_asan:
            inc_path = os.path.join(out_dir, f"incomplete_fix_seed_{inputs_tested}.bin")
            with open(inc_path, "wb") as f:
                f.write(mutated)
            incomplete_fix_seeds.append(inc_path)

        if u_code == 0 and p_code != 0 and not p_asan:
            divergence_count += 1

    elapsed = round(time.time() - start_time, 3)

    return {
        "status": "success",
        "total_inputs_tested": inputs_tested,
        "regression_detected": len(regression_seeds) > 0,
        "incomplete_fix_detected": len(incomplete_fix_seeds) > 0,
        "divergence_count": divergence_count,
        "regression_seeds": regression_seeds,
        "incomplete_fix_seeds": incomplete_fix_seeds,
        "execution_time_sec": elapsed
    }


def main():
    parser = argparse.ArgumentParser(description="ARTEX Differential Patch Fuzzer")
    parser.add_argument("--unpatched", required=True, help="Path to unpatched target binary")
    parser.add_argument("--patched", required=True, help="Path to patched target binary")
    parser.add_argument("--corpus-dir", help="Directory containing initial seeds")
    parser.add_argument("--pov-seed", help="Path to initial PoV crash seed")
    parser.add_argument("--max-inputs", type=int, default=50, help="Max mutated inputs to test")
    parser.add_argument("--timeout", type=float, default=2.0, help="Per-execution timeout in seconds")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Directory to save regression seeds")
    args = parser.parse_args()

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
        out_dir=args.out_dir
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
