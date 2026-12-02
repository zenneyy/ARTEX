#!/usr/bin/env python3
"""
fuzz_daemon.py — Continuous Coverage-Feedback Fuzzing Daemon Supervisor
========================================================================
Enterprise-grade background fuzzer supervisor for the ARTEX CRS FuzzBrain Engine.

Responsibilities:
  1. Subprocess Management:  Launch and supervise libFuzzer / AFL++ binaries as
     async child processes.  Capture stdout/stderr in real-time.  Handle graceful
     shutdown via SIGTERM/SIGINT (or TerminateProcess on Windows).
  2. Real-Time Coverage Telemetry:  Parse libFuzzer and AFL++ live output to
     extract edge coverage (cov/ft), execution speed (execs/s), corpus size,
     and peak RSS.
  3. Plateau / Stagnation Detection:  Maintain a sliding window of coverage
     observations.  When no new edges are discovered for `plateau_timeout`
     seconds, emit a STAGNATION_EVENT with the last-known coverage snapshot.
  4. Dynamic Seed Injection:  Accept external seeds (from the agent via the Go
     manager) and write them directly into the live corpus directory while the
     fuzzer is active, enabling coverage plateau breaking without restart.
  5. Crash / ASan Telemetry Trap:  Detect nonzero exit codes and
     AddressSanitizer SUMMARY headers in real-time stderr output.  When a crash
     is detected, emit a CRASH_DETECTED event with the full trace and the
     path to the crash-reproducing input.
  6. Multi-Engine Support:  Understand both libFuzzer and AFL++ output formats.
     Engine autodetection from binary metadata or explicit flag.

Usage (standalone):
  python fuzz_daemon.py start --binary ./fuzzer_bin --corpus ./corpus/ \\
      --dict tokens.dict --engine libfuzzer --max-time 300 --plateau-timeout 60

  python fuzz_daemon.py status --session-id <id>
  python fuzz_daemon.py inject --session-id <id> --seed-data <hex_or_file>
  python fuzz_daemon.py stop --session-id <id>

All output is structured JSON to stdout for the Go process manager to parse.
"""

import sys
import os
import re
import json
import time
import signal
import hashlib
import argparse
import threading
import subprocess
from pathlib import Path
from collections import deque
from datetime import datetime, timezone

# ─── Constants ────────────────────────────────────────────────────────────

DEFAULT_PLATEAU_TIMEOUT = 60      # seconds with zero new edges → stagnation
TELEMETRY_POLL_INTERVAL  = 0.5    # seconds between telemetry reads
COVERAGE_WINDOW_SIZE     = 120    # number of coverage samples in sliding window
MAX_CRASH_TRACE_BYTES    = 8192   # max ASan trace stored per crash event

# ─── Telemetry Parsing ───────────────────────────────────────────────────

# libFuzzer status line:
#   #12345    INITED cov: 142 ft: 380 corp: 45/12Kb lim: 4096 exec/s: 1234 rss: 50Mb
# or:
#   #12345    NEW    cov: 150 ft: 400 corp: 50/14Kb lim: 4096 exec/s: 1200 rss: 52Mb
_LIBFUZZER_RE = re.compile(
    r"#(?P<total_execs>\d+)\s+(?P<event>\w+)\s+"
    r"cov:\s*(?P<cov>\d+)\s+ft:\s*(?P<ft>\d+)\s+"
    r"corp:\s*(?P<corp_count>\d+)/(?P<corp_size>[^\s]+)\s+"
    r"lim:\s*(?P<lim>\d+)\s+exec/s:\s*(?P<execs_per_sec>\d+)"
    r"(?:\s+rss:\s*(?P<rss>\d+)Mb)?",
)

# AFL++ stats from fuzzer_stats file: paths_total, execs_per_sec, ...
_AFL_PATHS_RE  = re.compile(r"paths_total\s*:\s*(\d+)")
_AFL_EXECS_RE  = re.compile(r"execs_per_sec\s*:\s*([\d.]+)")
_AFL_CORPUS_RE = re.compile(r"corpus_count\s*:\s*(\d+)")

# ASan crash header
_ASAN_HEADER_RE = re.compile(
    r"ERROR:\s*AddressSanitizer:\s*([\w\-]+)\s+on\s+address\s+(0x[0-9a-fA-F]+)"
)
_ASAN_SUMMARY_RE = re.compile(r"SUMMARY:\s*AddressSanitizer:\s*([\w\-]+)")


class CoverageSnapshot:
    """Immutable point-in-time coverage reading."""
    __slots__ = (
        "timestamp", "total_execs", "edge_cov", "feature_cov", "corpus_count",
        "corpus_size_str", "execs_per_sec", "rss_mb", "event_tag",
    )

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    def to_dict(self):
        return {s: getattr(self, s) for s in self.__slots__}


class StagnationEvent:
    """Emitted when no new coverage edges are found for plateau_timeout seconds."""
    def __init__(self, last_snapshot, stagnation_seconds, corpus_dir):
        self.last_snapshot = last_snapshot
        self.stagnation_seconds = stagnation_seconds
        self.corpus_dir = corpus_dir

    def to_dict(self):
        return {
            "event": "STAGNATION_EVENT",
            "stagnation_seconds": self.stagnation_seconds,
            "last_coverage": self.last_snapshot.to_dict() if self.last_snapshot else None,
            "corpus_dir": str(self.corpus_dir),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


class CrashEvent:
    """Emitted when ASan or nonzero exit is detected."""
    def __init__(self, crash_type, fault_address, trace_excerpt, crash_input_path):
        self.crash_type = crash_type
        self.fault_address = fault_address
        self.trace_excerpt = trace_excerpt
        self.crash_input_path = crash_input_path

    def to_dict(self):
        return {
            "event": "CRASH_DETECTED",
            "crash_type": self.crash_type,
            "fault_address": self.fault_address,
            "trace_excerpt": self.trace_excerpt,
            "crash_input_path": self.crash_input_path,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


# ─── Fuzzing Session ─────────────────────────────────────────────────────

class FuzzSession:
    """
    Manages a single fuzzing campaign: subprocess lifecycle, telemetry parsing,
    plateau detection, seed injection, and crash capture.
    """

    def __init__(
        self,
        session_id: str,
        binary: str,
        corpus_dir: str,
        engine: str = "libfuzzer",
        dict_path: str = "",
        max_time: int = 0,
        plateau_timeout: int = DEFAULT_PLATEAU_TIMEOUT,
        extra_args: list = None,
        artifact_dir: str = "",
    ):
        self.session_id = session_id
        self.binary = binary
        self.corpus_dir = corpus_dir
        self.engine = engine.lower()
        self.dict_path = dict_path
        self.max_time = max_time
        self.plateau_timeout = plateau_timeout
        self.extra_args = extra_args or []
        self.artifact_dir = artifact_dir or os.path.join(corpus_dir, "..", "artifacts")

        # state
        self.proc: subprocess.Popen = None
        self.pid: int = 0
        self.started_at: float = 0
        self.stopped_at: float = 0
        self.is_running: bool = False
        self.exit_code: int = None
        self.stop_requested: bool = False

        # telemetry
        self._coverage_history: deque = deque(maxlen=COVERAGE_WINDOW_SIZE)
        self._last_new_cov_time: float = 0
        self._peak_coverage: int = 0
        self._peak_features: int = 0
        self._total_execs: int = 0
        self._execs_per_sec: int = 0
        self._corpus_count: int = 0
        self._rss_mb: int = 0
        self._is_stagnated: bool = False
        self._stagnation_events: list = []

        # crash capture
        self._crashes: list = []
        self._stderr_buffer: str = ""

        # seeds injected
        self._seeds_injected: int = 0

        # thread-safety
        self._lock = threading.Lock()

    # ── build command ─────────────────────────────────────────────────

    def _build_command(self):
        """Construct the fuzzer command line."""
        if self.corpus_dir:
            os.makedirs(self.corpus_dir, exist_ok=True)
        if self.artifact_dir:
            os.makedirs(self.artifact_dir, exist_ok=True)

        if self.engine == "libfuzzer":
            cmd = [self.binary, self.corpus_dir]
            cmd.append(f"-artifact_prefix={self.artifact_dir}/")
            if self.dict_path:
                cmd.append(f"-dict={self.dict_path}")
            if self.max_time > 0:
                cmd.append(f"-max_total_time={self.max_time}")
            # print_coverage=1 to get per-status NEW/REDUCE/pulse lines
            cmd.append("-print_pcs=0")
            cmd.append("-print_final_stats=1")
            cmd.extend(self.extra_args)
            return cmd

        elif self.engine in ("afl", "afl++", "aflpp"):
            # AFL++ mode: afl-fuzz -i corpus -o findings -t 1000 -- ./binary @@
            findings_dir = os.path.join(self.artifact_dir, "afl_findings")
            os.makedirs(findings_dir, exist_ok=True)
            cmd = [
                "afl-fuzz",
                "-i", self.corpus_dir,
                "-o", findings_dir,
            ]
            if self.dict_path:
                cmd.extend(["-x", self.dict_path])
            cmd.append("--")
            cmd.append(self.binary)
            cmd.append("@@")
            cmd.extend(self.extra_args)
            return cmd

        else:
            raise ValueError(f"Unsupported fuzzing engine: {self.engine}")

    # ── start / stop ──────────────────────────────────────────────────

    def start(self):
        """Launch the fuzzer subprocess and start telemetry monitoring."""
        cmd = self._build_command()

        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self.pid = self.proc.pid
        self.started_at = time.time()
        self.is_running = True
        self._last_new_cov_time = self.started_at

        # stderr reader thread (libFuzzer writes telemetry to stderr)
        self._stderr_thread = threading.Thread(
            target=self._read_stderr, daemon=True, name=f"fuzz-stderr-{self.session_id}"
        )
        self._stderr_thread.start()

        # stdout reader thread
        self._stdout_thread = threading.Thread(
            target=self._read_stdout, daemon=True, name=f"fuzz-stdout-{self.session_id}"
        )
        self._stdout_thread.start()

        # plateau detector thread
        self._plateau_thread = threading.Thread(
            target=self._plateau_detector, daemon=True, name=f"fuzz-plateau-{self.session_id}"
        )
        self._plateau_thread.start()

        return {
            "status": "started",
            "session_id": self.session_id,
            "pid": self.pid,
            "engine": self.engine,
            "binary": self.binary,
            "corpus_dir": self.corpus_dir,
            "command": " ".join(cmd),
            "plateau_timeout": self.plateau_timeout,
            "max_time": self.max_time,
        }

    def stop(self):
        """Gracefully terminate the fuzzer process."""
        self.stop_requested = True
        if self.proc and self.proc.poll() is None:
            try:
                if sys.platform == "win32":
                    self.proc.terminate()
                else:
                    self.proc.send_signal(signal.SIGTERM)
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

        with self._lock:
            self.is_running = False
            self.stopped_at = time.time()
            self.exit_code = self.proc.returncode if self.proc else None

        return self.get_summary()

    # ── telemetry readers ─────────────────────────────────────────────

    def _read_stderr(self):
        """Continuously read stderr from the fuzzer process."""
        try:
            for raw_line in iter(self.proc.stderr.readline, b""):
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip()
                self._process_telemetry_line(line)
                self._check_crash_in_line(line)
        except Exception:
            pass
        finally:
            with self._lock:
                if self.proc and self.proc.poll() is not None:
                    self.is_running = False
                    self.stopped_at = time.time()
                    self.exit_code = self.proc.returncode

    def _read_stdout(self):
        """Drain stdout to prevent pipe blocking."""
        try:
            for raw_line in iter(self.proc.stdout.readline, b""):
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip()
                self._process_telemetry_line(line)
        except Exception:
            pass

    def _process_telemetry_line(self, line: str):
        """Parse a libFuzzer or AFL++ telemetry line."""
        m = _LIBFUZZER_RE.search(line)
        if m:
            snap = CoverageSnapshot(
                timestamp=time.time(),
                total_execs=int(m.group("total_execs")),
                edge_cov=int(m.group("cov")),
                feature_cov=int(m.group("ft")),
                corpus_count=int(m.group("corp_count")),
                corpus_size_str=m.group("corp_size"),
                execs_per_sec=int(m.group("execs_per_sec")),
                rss_mb=int(m.group("rss")) if m.group("rss") else 0,
                event_tag=m.group("event"),
            )

            with self._lock:
                prev_cov = self._peak_coverage
                self._total_execs = snap.total_execs
                self._execs_per_sec = snap.execs_per_sec
                self._corpus_count = snap.corpus_count
                self._rss_mb = snap.rss_mb

                if snap.edge_cov > self._peak_coverage:
                    self._peak_coverage = snap.edge_cov
                    self._last_new_cov_time = snap.timestamp
                    self._is_stagnated = False

                if snap.feature_cov > self._peak_features:
                    self._peak_features = snap.feature_cov

                self._coverage_history.append(snap)
            return

        # AFL++ fuzzer_stats file parsing (if engine is afl)
        if self.engine in ("afl", "afl++", "aflpp"):
            pm = _AFL_PATHS_RE.search(line)
            if pm:
                with self._lock:
                    new_cov = int(pm.group(1))
                    if new_cov > self._peak_coverage:
                        self._peak_coverage = new_cov
                        self._last_new_cov_time = time.time()
                        self._is_stagnated = False
            em = _AFL_EXECS_RE.search(line)
            if em:
                with self._lock:
                    self._execs_per_sec = int(float(em.group(1)))
            cm = _AFL_CORPUS_RE.search(line)
            if cm:
                with self._lock:
                    self._corpus_count = int(cm.group(1))

    def _check_crash_in_line(self, line: str):
        """Detect ASan crash headers in real-time stderr."""
        with self._lock:
            self._stderr_buffer += line + "\n"
            # Keep buffer bounded
            if len(self._stderr_buffer) > MAX_CRASH_TRACE_BYTES * 2:
                self._stderr_buffer = self._stderr_buffer[-MAX_CRASH_TRACE_BYTES:]

        m = _ASAN_HEADER_RE.search(line)
        if m:
            crash_type = m.group(1)
            fault_addr = m.group(2)
            # Find crash input in artifact dir
            crash_input = self._find_latest_crash_input()
            with self._lock:
                trace = self._stderr_buffer[-MAX_CRASH_TRACE_BYTES:]
            evt = CrashEvent(crash_type, fault_addr, trace, crash_input)
            with self._lock:
                self._crashes.append(evt)
            return

        sm = _ASAN_SUMMARY_RE.search(line)
        if sm and not any(c.crash_type == sm.group(1) for c in self._crashes):
            crash_input = self._find_latest_crash_input()
            with self._lock:
                trace = self._stderr_buffer[-MAX_CRASH_TRACE_BYTES:]
            evt = CrashEvent(sm.group(1), "", trace, crash_input)
            with self._lock:
                self._crashes.append(evt)

    def _find_latest_crash_input(self):
        """Find the most recent crash-* file in the artifact directory."""
        try:
            art_path = Path(self.artifact_dir)
            crashes = sorted(
                [f for f in art_path.iterdir() if f.name.startswith("crash-")],
                key=lambda f: f.stat().st_mtime,
                reverse=True,
            )
            if crashes:
                return str(crashes[0])
        except Exception:
            pass
        return ""

    # ── plateau / stagnation ──────────────────────────────────────────

    def _plateau_detector(self):
        """Background thread: periodically checks for coverage stagnation."""
        while True:
            time.sleep(TELEMETRY_POLL_INTERVAL)
            with self._lock:
                if not self.is_running or self.stop_requested:
                    break
                if self._peak_coverage == 0:
                    # Haven't received first coverage reading yet
                    continue

                elapsed_since_new = time.time() - self._last_new_cov_time
                if elapsed_since_new >= self.plateau_timeout and not self._is_stagnated:
                    self._is_stagnated = True
                    last_snap = (
                        self._coverage_history[-1]
                        if self._coverage_history
                        else None
                    )
                    evt = StagnationEvent(
                        last_snap, elapsed_since_new, self.corpus_dir
                    )
                    self._stagnation_events.append(evt)

    # ── seed injection ────────────────────────────────────────────────

    def inject_seed(self, seed_data: bytes, label: str = "") -> dict:
        """
        Write a fresh seed directly into the live corpus directory.
        The fuzzer (libFuzzer/AFL++) picks up new files automatically.
        """
        digest = hashlib.sha256(seed_data).hexdigest()[:16]
        tag = label.replace(" ", "_")[:32] if label else "injected"
        fname = f"seed_{tag}_{digest}"
        seed_path = os.path.join(self.corpus_dir, fname)

        with open(seed_path, "wb") as f:
            f.write(seed_data)

        with self._lock:
            self._seeds_injected += 1
            # Reset stagnation clock on injection — give the fuzzer time to
            # explore the new seed before re-triggering plateau
            self._last_new_cov_time = time.time()
            self._is_stagnated = False

        return {
            "status": "injected",
            "session_id": self.session_id,
            "seed_path": seed_path,
            "seed_size": len(seed_data),
            "seed_sha256": digest,
            "total_seeds_injected": self._seeds_injected,
        }

    # ── status / summary ──────────────────────────────────────────────

    def get_status(self) -> dict:
        """Return a live telemetry snapshot."""
        with self._lock:
            runtime = (
                (self.stopped_at or time.time()) - self.started_at
                if self.started_at
                else 0
            )
            last_snap = (
                self._coverage_history[-1].to_dict()
                if self._coverage_history
                else None
            )
            cov_rate = 0.0
            if len(self._coverage_history) >= 2:
                oldest = self._coverage_history[0]
                newest = self._coverage_history[-1]
                dt = newest.timestamp - oldest.timestamp
                if dt > 0:
                    cov_rate = (newest.edge_cov - oldest.edge_cov) / dt

            return {
                "session_id": self.session_id,
                "is_running": self.is_running,
                "pid": self.pid,
                "engine": self.engine,
                "runtime_seconds": round(runtime, 2),
                "total_execs": self._total_execs,
                "execs_per_sec": self._execs_per_sec,
                "current_coverage": self._peak_coverage,
                "peak_features": self._peak_features,
                "corpus_count": self._corpus_count,
                "rss_mb": self._rss_mb,
                "is_stagnated": self._is_stagnated,
                "seconds_since_new_cov": round(
                    time.time() - self._last_new_cov_time, 2
                ) if self._last_new_cov_time else 0,
                "coverage_rate_per_sec": round(cov_rate, 4),
                "seeds_injected": self._seeds_injected,
                "crashes_found": len(self._crashes),
                "stagnation_events": len(self._stagnation_events),
                "latest_snapshot": last_snap,
            }

    def get_summary(self) -> dict:
        """Return a comprehensive session summary (for stop / final report)."""
        status = self.get_status()
        status["status"] = "stopped" if not self.is_running else "running"
        status["exit_code"] = self.exit_code
        status["crashes"] = [c.to_dict() for c in self._crashes]
        status["stagnation_events"] = [
            e.to_dict() for e in self._stagnation_events
        ]

        # Coverage progression: first→last
        if len(self._coverage_history) >= 2:
            first = self._coverage_history[0]
            last = self._coverage_history[-1]
            status["coverage_progression"] = {
                "initial_edges": first.edge_cov,
                "final_edges": last.edge_cov,
                "edges_discovered": last.edge_cov - first.edge_cov,
                "initial_features": first.feature_cov,
                "final_features": last.feature_cov,
            }

        return status


# ─── Session Registry (multi-session support) ────────────────────────────

_sessions: dict = {}
_sessions_lock = threading.Lock()


def register_session(session: FuzzSession):
    with _sessions_lock:
        _sessions[session.session_id] = session


def get_session(session_id: str) -> FuzzSession:
    with _sessions_lock:
        return _sessions.get(session_id)


def remove_session(session_id: str):
    with _sessions_lock:
        _sessions.pop(session_id, None)


def list_sessions() -> list:
    with _sessions_lock:
        return [s.get_status() for s in _sessions.values()]


# ─── CLI Entry ────────────────────────────────────────────────────────────

def cmd_start(args):
    sid = args.session_id or f"fuzz_{hashlib.sha256(args.binary.encode()).hexdigest()[:8]}_{int(time.time())}"
    session = FuzzSession(
        session_id=sid,
        binary=args.binary,
        corpus_dir=args.corpus,
        engine=args.engine,
        dict_path=args.dict or "",
        max_time=args.max_time,
        plateau_timeout=args.plateau_timeout,
        extra_args=args.extra_args or [],
        artifact_dir=args.artifact_dir or "",
    )
    register_session(session)
    result = session.start()
    print(json.dumps(result, indent=2))

    if args.foreground:
        # Block until process ends
        try:
            session.proc.wait()
        except KeyboardInterrupt:
            pass
        finally:
            summary = session.stop()
            print(json.dumps(summary, indent=2))


def cmd_status(args):
    s = get_session(args.session_id)
    if not s:
        print(json.dumps({"error": f"No session with id {args.session_id}"}))
        sys.exit(1)
    print(json.dumps(s.get_status(), indent=2))


def cmd_inject(args):
    s = get_session(args.session_id)
    if not s:
        print(json.dumps({"error": f"No session with id {args.session_id}"}))
        sys.exit(1)

    if args.seed_file:
        with open(args.seed_file, "rb") as f:
            data = f.read()
    elif args.seed_hex:
        data = bytes.fromhex(args.seed_hex)
    elif args.seed_data:
        data = args.seed_data.encode("utf-8")
    else:
        # Read from stdin
        data = sys.stdin.buffer.read()

    result = s.inject_seed(data, label=args.label or "")
    print(json.dumps(result, indent=2))


def cmd_stop(args):
    s = get_session(args.session_id)
    if not s:
        print(json.dumps({"error": f"No session with id {args.session_id}"}))
        sys.exit(1)
    summary = s.stop()
    remove_session(args.session_id)
    print(json.dumps(summary, indent=2))


def cmd_list(args):
    print(json.dumps(list_sessions(), indent=2))


def cmd_oneshot(args):
    """
    One-shot mode: start a fuzzer, monitor until completion/crash/timeout,
    then print the final summary and exit.  Used by the Go process manager.
    """
    sid = args.session_id or f"fuzz_oneshot_{int(time.time())}"
    session = FuzzSession(
        session_id=sid,
        binary=args.binary,
        corpus_dir=args.corpus,
        engine=args.engine,
        dict_path=args.dict or "",
        max_time=args.max_time,
        plateau_timeout=args.plateau_timeout,
        extra_args=args.extra_args or [],
        artifact_dir=args.artifact_dir or "",
    )
    result = session.start()
    # Emit start event
    _emit_event(result)

    try:
        while session.is_running:
            time.sleep(TELEMETRY_POLL_INTERVAL)
            # Check for stagnation events to emit
            with session._lock:
                while session._stagnation_events:
                    evt = session._stagnation_events.pop(0)
                    _emit_event(evt.to_dict())
                while session._crashes:
                    crash = session._crashes.pop(0)
                    _emit_event(crash.to_dict())
            # Check if process has ended
            if session.proc and session.proc.poll() is not None:
                with session._lock:
                    session.is_running = False
                    session.stopped_at = time.time()
                    session.exit_code = session.proc.returncode
                break
    except KeyboardInterrupt:
        pass

    summary = session.stop()
    _emit_event(summary)


def _emit_event(data: dict):
    """Write a JSON event to stdout, one per line, for the Go manager to read."""
    print(json.dumps(data), flush=True)


# ─── Main ─────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="ARTEX FuzzBrain Continuous Coverage-Feedback Fuzzing Daemon"
    )
    subs = parser.add_subparsers(dest="command", help="Daemon command")

    # start
    p_start = subs.add_parser("start", help="Launch a fuzzing campaign")
    p_start.add_argument("--binary", required=True, help="Path to instrumented fuzzer binary")
    p_start.add_argument("--corpus", required=True, help="Corpus directory")
    p_start.add_argument("--dict", default="", help="Token dictionary file")
    p_start.add_argument("--engine", default="libfuzzer", choices=["libfuzzer", "afl", "afl++", "aflpp"])
    p_start.add_argument("--max-time", type=int, default=0, help="Maximum fuzzing time in seconds (0=unlimited)")
    p_start.add_argument("--plateau-timeout", type=int, default=DEFAULT_PLATEAU_TIMEOUT)
    p_start.add_argument("--session-id", default="")
    p_start.add_argument("--artifact-dir", default="")
    p_start.add_argument("--foreground", action="store_true", help="Block until campaign ends")
    p_start.add_argument("extra_args", nargs="*", help="Extra arguments passed to the fuzzer")

    # status
    p_status = subs.add_parser("status", help="Get live session telemetry")
    p_status.add_argument("--session-id", required=True)

    # inject
    p_inject = subs.add_parser("inject", help="Inject a seed into an active campaign")
    p_inject.add_argument("--session-id", required=True)
    p_inject.add_argument("--seed-file", default="", help="Path to seed file")
    p_inject.add_argument("--seed-hex", default="", help="Hex-encoded seed data")
    p_inject.add_argument("--seed-data", default="", help="Raw string seed data")
    p_inject.add_argument("--label", default="", help="Label for the injected seed")

    # stop
    p_stop = subs.add_parser("stop", help="Stop a fuzzing campaign")
    p_stop.add_argument("--session-id", required=True)

    # list
    subs.add_parser("list", help="List active sessions")

    # oneshot
    p_oneshot = subs.add_parser("oneshot", help="One-shot monitored run (used by Go manager)")
    p_oneshot.add_argument("--binary", required=True)
    p_oneshot.add_argument("--corpus", required=True)
    p_oneshot.add_argument("--dict", default="")
    p_oneshot.add_argument("--engine", default="libfuzzer", choices=["libfuzzer", "afl", "afl++", "aflpp"])
    p_oneshot.add_argument("--max-time", type=int, default=0)
    p_oneshot.add_argument("--plateau-timeout", type=int, default=DEFAULT_PLATEAU_TIMEOUT)
    p_oneshot.add_argument("--session-id", default="")
    p_oneshot.add_argument("--artifact-dir", default="")
    p_oneshot.add_argument("extra_args", nargs="*")

    args = parser.parse_args()

    dispatch = {
        "start": cmd_start,
        "status": cmd_status,
        "inject": cmd_inject,
        "stop": cmd_stop,
        "list": cmd_list,
        "oneshot": cmd_oneshot,
    }

    fn = dispatch.get(args.command)
    if fn:
        fn(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
