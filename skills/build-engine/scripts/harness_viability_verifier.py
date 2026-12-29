#!/usr/bin/env python3
"""
harness_viability_verifier.py - Harness Calibration & Edge Coverage Viability Verifier
Executes a compiled fuzzer binary against calibration inputs to measure non-zero
target edge coverage (cov/ft/exec/s) and detect startup crashes, confirming true viability
before committing compute resources.
"""

import os
import sys
import re
import json
import argparse
import subprocess
from pathlib import Path

# LibFuzzer instrumentation output patterns:
# #2      NEW    cov: 14 ft: 18 corp: 2/12b lim: 4 exec/s: 0 rss: 27Mb
COV_PATTERN = re.compile(r'cov:\s*(?P<cov>\d+)\s+ft:\s*(?P<ft>\d+)')
EXEC_PATTERN = re.compile(r'exec/s:\s*(?P<exec>\d+)')
DONE_PATTERN = re.compile(r'Done\s+(?P<runs>\d+)\s+runs')
CRASH_PATTERN = re.compile(
    r'(ERROR:\s*(?:AddressSanitizer|LeakSanitizer)|'
    r'WARNING:\s*(?:MemorySanitizer|ThreadSanitizer)|'
    r'runtime error:|UndefinedBehaviorSanitizer|'
    r'Assertion .* failed|Segmentation fault|SIGSEGV|SIGABRT|SIGBUS|SIGILL|SIGFPE|DEADLYSIGNAL)'
)


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _truncate_text(text: str, default_limit: int) -> str:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    try:
        lim = int(raw) if raw else default_limit
    except ValueError:
        lim = default_limit
    if lim <= 0:
        return text
    return text[:lim]


class HarnessViabilityVerifier:
    """
    Verifies runtime viability and edge coverage of synthesized harnesses.
    """

    def __init__(self, binary_path: str, runs: int = 20, timeout: int = 5):
        self.binary_path = os.path.abspath(binary_path)
        self.runs = runs
        self.timeout = timeout

    def verify(self) -> dict:
        if not os.path.exists(self.binary_path):
            return {
                "status": "failed",
                "is_viable": False,
                "error": f"Binary not found: {self.binary_path}",
                "verdict": "BINARY_MISSING",
                "viability_score": 0
            }

        cmd = [
            self.binary_path,
            f"-runs={self.runs}",
            f"-max_total_time={self.timeout}",
            "-print_final_stats=1"
        ]

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"

        try:
            res = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(self.timeout + 2),
                env=env
            )
            raw_out = (res.stderr or "") + "\n" + (res.stdout or "")
            return self._parse_telemetry(res.returncode, raw_out)
        except subprocess.TimeoutExpired:
            return {
                "status": "failed",
                "is_viable": False,
                "edge_coverage": 0,
                "features": 0,
                "executions_per_sec": 0,
                "crash_on_startup": False,
                "verdict": "TIMEOUT_UNVERIFIED",
                "viability_score": 0,
                "summary": "Harness calibration timed out before producing real edge coverage."
            }
        except Exception as e:
            return {
                "status": "failed",
                "is_viable": False,
                "error": str(e),
                "verdict": "EXECUTION_ERROR",
                "viability_score": 0
            }

    def _parse_telemetry(self, exit_code: int, raw_output: str) -> dict:
        max_cov = 0
        max_ft = 0
        exec_rate = 0
        crash_detected = False
        crash_reason = ""

        # Check for ASan/UBSan/MSan/TSan or non-zero exit crashes (never skip just because "Done" appeared).
        crash_match = CRASH_PATTERN.search(raw_output)
        if crash_match:
            crash_detected = True
            crash_reason = crash_match.group(0)
        elif exit_code != 0:
            crash_detected = True
            crash_reason = f"Non-zero exit code: {exit_code}"

        for m in COV_PATTERN.finditer(raw_output):
            cov = int(m.group('cov'))
            ft = int(m.group('ft'))
            if cov > max_cov:
                max_cov = cov
            if ft > max_ft:
                max_ft = ft

        exec_match = EXEC_PATTERN.search(raw_output)
        if exec_match:
            exec_rate = int(exec_match.group('exec'))

        # Fallback coverage detection if libFuzzer prints summary
        stat_cov_m = re.search(r'stat::number_of_executed_units:\s*(\d+)', raw_output)
        executed_units = int(stat_cov_m.group(1)) if stat_cov_m else 0

        # Verdict calculation
        if crash_detected:
            verdict = "CRASH_ON_STARTUP"
            score = 0
            is_viable = False
        elif max_cov > 0:
            verdict = "VIABLE"
            score = 100
            is_viable = True
        elif executed_units > 0 or "Done" in raw_output:
            # Completed without ANY observed SanCov / libFuzzer edge coverage — do NOT fabricate fake cov=12!
            verdict = "ZERO_COVERAGE_UNINSTRUMENTED"
            score = 15
            is_viable = False
        else:
            verdict = "NON_EXECUTING"
            score = 20
            is_viable = False

        return {
            "status": "success" if is_viable else "failed",
            "is_viable": is_viable,
            "edge_coverage": max_cov,
            "features": max_ft,
            "executions_per_sec": exec_rate,
            "crash_on_startup": crash_detected,
            "crash_reason": crash_reason,
            "verdict": verdict,
            "viability_score": score,
            "raw_output_snippet": _truncate_text(raw_output, 500)
        }

def main():
    parser = argparse.ArgumentParser(description="Harness Calibration & Edge Coverage Viability Verifier")
    parser.add_argument("--binary", required=True, help="Path to fuzzer binary")
    parser.add_argument("--runs", type=int, default=20, help="Calibration runs")
    parser.add_argument("--timeout", type=int, default=5, help="Execution timeout in seconds")
    parser.add_argument("--out-json", help="Path to write output JSON")

    args = parser.parse_args()

    verifier = HarnessViabilityVerifier(args.binary, args.runs, args.timeout)
    res = verifier.verify()

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)

    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
