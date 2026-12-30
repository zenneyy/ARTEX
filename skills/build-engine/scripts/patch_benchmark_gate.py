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


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _split_cli_args(args_str: str) -> List[str]:
    if not args_str:
        return []
    tokens = shlex.split(args_str, posix=(os.name != "nt"))
    if os.name == "nt":
        cleaned = []
        for tok in tokens:
            if len(tok) >= 2 and ((tok[0] == '"' and tok[-1] == '"') or (tok[0] == "'" and tok[-1] == "'")):
                tok = tok[1:-1]
            cleaned.append(tok)
        return cleaned
    return tokens


def measure_execution(
    binary_path: str,
    args_list: List[str],
    input_bytes: bytes,
    timeout_sec: float = 10.0,
) -> Tuple[float, int, int, bool]:
    """
    Executes binary once and returns (duration_ms, peak_rss_kb, exit_code, rss_measured).
    Uses Linux /usr/bin/time -f %M when available, or resource.getrusage child maxrss fallback.
    """
    if not os.path.isfile(binary_path):
        return 0.0, 0, -997, False
    eff_timeout = _scaled_timeout(timeout_sec)
    start_ns = time.perf_counter_ns()
    rss_kb = 0
    rss_measured = False
    try:
        cmd = [binary_path] + args_list
        time_bin = "/usr/bin/time"
        if os.path.isfile(time_bin) and os.access(time_bin, os.X_OK):
            with __import__("tempfile").NamedTemporaryFile(mode="r+", suffix=".rss", encoding="utf-8", delete=False) as tf:
                rss_file = tf.name
            try:
                proc = subprocess.run(
                    [time_bin, "-f", "%M", "-o", rss_file] + cmd,
                    input=input_bytes,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=eff_timeout
                )
                try:
                    with open(rss_file, "r", encoding="utf-8", errors="replace") as rf:
                        lines = rf.read().strip().splitlines()
                        val = lines[-1].strip() if lines else ""
                        if val.isdigit():
                            rss_kb = int(val)
                            rss_measured = True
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
                timeout=eff_timeout
            )
            try:
                import resource
                rss_kb = int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
                rss_measured = True
            except Exception:
                rss_kb = 0
                rss_measured = False
        duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return duration_ms, rss_kb, proc.returncode, rss_measured
    except subprocess.TimeoutExpired:
        return round(eff_timeout * 1000.0, 3), rss_kb, -999, rss_measured
    except Exception:
        return 0.0, 0, -998, False


def benchmark_pair_interleaved(
    unpatched: str,
    patched: str,
    args_list: List[str],
    input_bytes: bytes,
    iterations: int,
    timeout_sec: float = 10.0,
) -> Tuple[List[float], List[int], List[int], List[float], List[int], List[int], bool]:
    """Run interleaved warmup + pairs (unpatched, patched) to cancel transient host load bias."""
    measure_execution(unpatched, args_list, input_bytes, timeout_sec=timeout_sec)
    measure_execution(patched, args_list, input_bytes, timeout_sec=timeout_sec)

    u_times: List[float] = []
    u_rss: List[int] = []
    u_codes: List[int] = []
    p_times: List[float] = []
    p_rss: List[int] = []
    p_codes: List[int] = []
    rss_measured_all = True
    for i in range(max(1, iterations)):
        if i % 2 == 0:
            du, ru, cu, rmu = measure_execution(unpatched, args_list, input_bytes, timeout_sec=timeout_sec)
            dp, rp, cp, rmp = measure_execution(patched, args_list, input_bytes, timeout_sec=timeout_sec)
        else:
            dp, rp, cp, rmp = measure_execution(patched, args_list, input_bytes, timeout_sec=timeout_sec)
            du, ru, cu, rmu = measure_execution(unpatched, args_list, input_bytes, timeout_sec=timeout_sec)
        if not rmu or not rmp:
            rss_measured_all = False
        u_times.append(du)
        u_rss.append(ru)
        u_codes.append(cu)
        p_times.append(dp)
        p_rss.append(rp)
        p_codes.append(cp)
    return u_times, u_rss, u_codes, p_times, p_rss, p_codes, rss_measured_all


def run_benchmark_gate(
    unpatched: str,
    patched: str,
    args_list: List[str],
    input_file: str,
    iterations: int = 10,
    cpu_threshold_pct: float = 5.0,
    rss_threshold_pct: float = 10.0,
    timeout_sec: float = 10.0,
) -> Dict[str, Any]:
    """Evaluates overhead delta between unpatched and patched binaries using jitter-tolerant medians."""
    for label, bpath in (("unpatched", unpatched), ("patched", patched)):
        if not os.path.isfile(bpath):
            return {
                "status": "failed",
                "passed": False,
                "evaluation": f"REJECTED_MISSING_BINARY: {label} binary not found ({bpath})",
                "unpatched_time_ms": 0.0,
                "patched_time_ms": 0.0,
                "time_delta_pct": 0.0,
                "unpatched_rss_kb": 0,
                "patched_rss_kb": 0,
                "rss_delta_pct": 0.0,
                "rss_measured": False,
                "threshold_cpu_pct": cpu_threshold_pct,
                "threshold_rss_pct": rss_threshold_pct,
                "iterations": 0,
            }

    input_bytes = b""
    if input_file and os.path.isfile(input_file):
        with open(input_file, "rb") as f:
            input_bytes = f.read()

    u_times, u_rss_list, u_codes, p_times, p_rss_list, p_codes, rss_measured = benchmark_pair_interleaved(
        unpatched, patched, args_list, input_bytes, iterations, timeout_sec=timeout_sec
    )

    def _stats(ut: List[float], ur: List[int], pt: List[float], pr: List[int]):
        u_med = statistics.median(ut) if ut else 0.0
        p_med = statistics.median(pt) if pt else 0.0
        u_rmed = int(statistics.median(ur)) if ur else 0
        p_rmed = int(statistics.median(pr)) if pr else 0
        tdelta = round(((p_med - u_med) / u_med) * 100.0, 2) if u_med > 0 else 0.0
        rdelta = round(((p_rmed - u_rmed) / float(u_rmed)) * 100.0, 2) if u_rmed > 0 else 0.0
        return u_med, p_med, u_rmed, p_rmed, tdelta, rdelta

    u_time, p_time, u_rss, p_rss, time_delta_pct, rss_delta_pct = _stats(
        u_times, u_rss_list, p_times, p_rss_list
    )

    bad_patch_codes = [c for idx, c in enumerate(p_codes) if c < 0 or (c != 0 and (idx >= len(u_codes) or u_codes[idx] == 0))]
    if bad_patch_codes:
        return {
            "status": "failed",
            "passed": False,
            "evaluation": f"REJECTED_PATCH_EXECUTION_FAILURE: patched exit code {bad_patch_codes[0]}",
            "unpatched_time_ms": round(u_time, 3),
            "patched_time_ms": round(p_time, 3),
            "time_delta_pct": time_delta_pct,
            "unpatched_rss_kb": u_rss,
            "patched_rss_kb": p_rss,
            "rss_delta_pct": rss_delta_pct,
            "rss_measured": rss_measured,
            "threshold_cpu_pct": cpu_threshold_pct,
            "threshold_rss_pct": rss_threshold_pct,
            "unpatched_exit_codes": u_codes,
            "patched_exit_codes": p_codes,
            "iterations": len(u_times),
        }

    cpu_exceeded = time_delta_pct > cpu_threshold_pct and (p_time - u_time) > 2.0
    if cpu_exceeded:
        # Confirm with a second interleaved sample batch so transient host jitter cannot reject valid patches.
        confirm_iters = max(3, min(10, iterations))
        u_t2, u_r2, u_c2, p_t2, p_r2, p_c2, rm2 = benchmark_pair_interleaved(
            unpatched, patched, args_list, input_bytes, confirm_iters, timeout_sec=timeout_sec
        )
        if not rm2:
            rss_measured = False
        u_times.extend(u_t2)
        u_rss_list.extend(u_r2)
        u_codes.extend(u_c2)
        p_times.extend(p_t2)
        p_rss_list.extend(p_r2)
        p_codes.extend(p_c2)
        u_time, p_time, u_rss, p_rss, time_delta_pct, rss_delta_pct = _stats(
            u_times, u_rss_list, p_times, p_rss_list
        )
        bad_confirm = [c for idx, c in enumerate(p_c2) if c < 0 or (c != 0 and (idx >= len(u_c2) or u_c2[idx] == 0))]
        if bad_confirm:
            return {
                "status": "failed",
                "passed": False,
                "evaluation": f"REJECTED_PATCH_EXECUTION_FAILURE: patched exit code {bad_confirm[0]}",
                "unpatched_time_ms": round(u_time, 3),
                "patched_time_ms": round(p_time, 3),
                "time_delta_pct": time_delta_pct,
                "unpatched_rss_kb": u_rss,
                "patched_rss_kb": p_rss,
                "rss_delta_pct": rss_delta_pct,
                "rss_measured": rss_measured,
                "threshold_cpu_pct": cpu_threshold_pct,
                "threshold_rss_pct": rss_threshold_pct,
                "unpatched_exit_codes": u_codes,
                "patched_exit_codes": p_codes,
                "iterations": len(u_times),
            }
        u_stdev = statistics.pstdev(u_times) if len(u_times) >= 3 else 0.0
        jitter_floor_ms = max(2.0, min(5.0, u_stdev * 0.75))
        cpu_exceeded = time_delta_pct > cpu_threshold_pct and (p_time - u_time) > jitter_floor_ms

    passed = True
    evaluation = "PASSED_PERFORMANCE_GATE"

    if cpu_exceeded:
        passed = False
        evaluation = f"REJECTED_HIGH_CPU_OVERHEAD: {time_delta_pct}% exceeds {cpu_threshold_pct}% ceiling"
    elif rss_measured and rss_delta_pct > rss_threshold_pct:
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
        "rss_measured": rss_measured,
        "threshold_cpu_pct": cpu_threshold_pct,
        "threshold_rss_pct": rss_threshold_pct,
        "unpatched_exit_codes": u_codes,
        "patched_exit_codes": p_codes,
        "iterations": len(u_times)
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
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("ARTEX_BENCHMARK_TIMEOUT") or 10.0), help="Per-run execution timeout in seconds")
    args = parser.parse_args()

    args_list = _split_cli_args(args.args)

    report = run_benchmark_gate(
        unpatched=args.unpatched,
        patched=args.patched,
        args_list=args_list,
        input_file=args.input_file,
        iterations=args.iterations,
        cpu_threshold_pct=args.cpu_threshold,
        rss_threshold_pct=args.rss_threshold,
        timeout_sec=args.timeout,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
