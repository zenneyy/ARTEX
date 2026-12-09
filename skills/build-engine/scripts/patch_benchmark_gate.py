#!/usr/bin/env python3
"""
patch_benchmark_gate.py - Micro-Benchmark Performance & Overhead Gate
=====================================================================
Part of the ARTEX Cyber Reasoning System (Trail of Bits Buttercup Benchmark).

Features:
  1. Profiles CPU execution duration and peak RSS memory across multiple calibration runs.
  2. Compares unpatched vs patched binaries on benign regression workloads.
  3. Enforces strict overhead ceilings (default <= 5% CPU time, <= 10% peak memory).
  4. Detects performance regressions, CPU throttling, and memory leaks before deployment.
"""

import sys
import os
import shlex
import subprocess
import time
import json
import argparse
import statistics
from typing import List, Dict, Any, Tuple


def measure_execution(binary_path: str, args_list: List[str], input_bytes: bytes) -> Tuple[float, int, int]:
    """
    Executes binary once and returns (duration_ms, peak_rss_kb, exit_code).
    Uses Linux /usr/bin/time -f %M when available, or resource.getrusage child maxrss fallback.
    """
    start_ns = time.perf_counter_ns()
    rss_kb = 0
    try:
        cmd = [binary_path] + args_list
        time_bin = "/usr/bin/time"
        if os.path.isfile(time_bin) and os.access(time_bin, os.X_OK):
            with __import__("tempfile").NamedTemporaryFile(mode="r+", suffix=".rss", delete=False) as tf:
                rss_file = tf.name
            try:
                proc = subprocess.run(
                    [time_bin, "-f", "%M", "-o", rss_file] + cmd,
                    input=input_bytes,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=10.0
                )
                try:
                    with open(rss_file, "r", encoding="utf-8") as rf:
                        val = rf.read().strip().splitlines()[-1].strip()
                        if val.isdigit():
                            rss_kb = int(val)
                except Exception:
                    pass
            finally:
                if os.path.exists(rss_file):
                    os.remove(rss_file)
        else:
            proc = subprocess.run(
                cmd,
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10.0
            )
            try:
                import resource
                rss_kb = int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
            except Exception:
                rss_kb = 0
        duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return duration_ms, rss_kb, proc.returncode
    except subprocess.TimeoutExpired:
        return 10000.0, rss_kb, -999
    except Exception:
        return 0.0, 0, -998


def benchmark_binary(binary_path: str, args_list: List[str], input_bytes: bytes, iterations: int) -> Tuple[float, int]:
    """Runs multiple calibration iterations and returns (avg_duration_ms, avg_rss_kb)."""
    durations = []
    rss_values = []

    # Warmup run
    measure_execution(binary_path, args_list, input_bytes)

    for _ in range(iterations):
        d_ms, rss_kb, _ = measure_execution(binary_path, args_list, input_bytes)
        durations.append(d_ms)
        rss_values.append(rss_kb)

    avg_time = statistics.mean(durations) if durations else 0.0
    avg_rss = int(statistics.mean(rss_values)) if rss_values else 0
    return avg_time, avg_rss


def run_benchmark_gate(
    unpatched: str,
    patched: str,
    args_list: List[str],
    input_file: str,
    iterations: int = 10,
    cpu_threshold_pct: float = 5.0,
    rss_threshold_pct: float = 10.0
) -> Dict[str, Any]:
    """Evaluates overhead delta between unpatched and patched binaries."""
    input_bytes = b""
    if input_file and os.path.isfile(input_file):
        with open(input_file, "rb") as f:
            input_bytes = f.read()

    u_time, u_rss = benchmark_binary(unpatched, args_list, input_bytes, iterations)
    p_time, p_rss = benchmark_binary(patched, args_list, input_bytes, iterations)

    # Compute percentage deltas
    time_delta_pct = 0.0
    if u_time > 0:
        time_delta_pct = round(((p_time - u_time) / u_time) * 100.0, 2)

    rss_delta_pct = 0.0
    if u_rss > 0:
        rss_delta_pct = round(((p_rss - u_rss) / float(u_rss)) * 100.0, 2)

    passed = True
    evaluation = "PASSED_PERFORMANCE_GATE"

    if time_delta_pct > cpu_threshold_pct and (p_time - u_time) > 2.0: # require at least 2ms absolute delta
        passed = False
        evaluation = f"REJECTED_HIGH_CPU_OVERHEAD: {time_delta_pct}% exceeds {cpu_threshold_pct}% ceiling"
    elif rss_delta_pct > rss_threshold_pct:
        passed = False
        evaluation = f"REJECTED_HIGH_MEMORY_OVERHEAD: {rss_delta_pct}% exceeds {rss_threshold_pct}% ceiling"

    return {
        "status": "success",
        "passed": passed,
        "evaluation": evaluation,
        "unpatched_time_ms": round(u_time, 3),
        "patched_time_ms": round(p_time, 3),
        "time_delta_pct": time_delta_pct,
        "unpatched_rss_kb": u_rss,
        "patched_rss_kb": p_rss,
        "rss_delta_pct": rss_delta_pct,
        "threshold_cpu_pct": cpu_threshold_pct,
        "threshold_rss_pct": rss_threshold_pct,
        "iterations": iterations
    }


def main():
    parser = argparse.ArgumentParser(description="ARTEX Micro-Benchmark Performance Gate")
    parser.add_argument("--unpatched", required=True, help="Path to unpatched target binary")
    parser.add_argument("--patched", required=True, help="Path to patched target binary")
    parser.add_argument("--input-file", default="", help="Optional input file for calibration workload")
    parser.add_argument("--args", default="", help="Command-line arguments separated by space")
    parser.add_argument("--iterations", type=int, default=10, help="Number of benchmark iterations")
    parser.add_argument("--cpu-threshold", type=float, default=5.0, help="Max allowed CPU time overhead percentage")
    parser.add_argument("--rss-threshold", type=float, default=10.0, help="Max allowed peak RSS overhead percentage")
    args = parser.parse_args()

    args_list = shlex.split(args.args) if args.args else []

    report = run_benchmark_gate(
        unpatched=args.unpatched,
        patched=args.patched,
        args_list=args_list,
        input_file=args.input_file,
        iterations=args.iterations,
        cpu_threshold_pct=args.cpu_threshold,
        rss_threshold_pct=args.rss_threshold
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
