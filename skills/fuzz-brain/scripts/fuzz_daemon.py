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
import shutil
import signal
import hashlib
import argparse
import threading
import subprocess
from pathlib import Path
from collections import deque
from datetime import datetime, timezone

# ─── Constants ────────────────────────────────────────────────────────────

DEFAULT_PLATEAU_TIMEOUT = 60      # seconds with zero new edges -> stagnation
TELEMETRY_POLL_INTERVAL = 0.5     # seconds between telemetry reads
COVERAGE_WINDOW_SIZE = 120        # number of coverage samples in sliding window
MAX_CRASH_TRACE_BYTES = 8192      # max sanitizer trace stored per crash event


def _resolve_timeout_scale() -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    if not raw:
        return 1.0
    try:
        return max(0.1, float(raw))
    except ValueError:
        return 1.0


def _resolve_trace_limit() -> int:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return MAX_CRASH_TRACE_BYTES
    try:
        return max(0, int(raw))
    except ValueError:
        return MAX_CRASH_TRACE_BYTES


def _clip_trace(text: str, default_limit: int = MAX_CRASH_TRACE_BYTES) -> str:
    lim = _resolve_trace_limit() if default_limit == MAX_CRASH_TRACE_BYTES else default_limit
    if lim <= 0 or len(text) <= lim:
        return text
    return text[-lim:]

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

# AFL++ stats from fuzzer_stats file: paths_total, bitmap_cvg, edges_found, execs_per_sec, ...
_AFL_PATHS_RE = re.compile(r"paths_total\s*:\s*(\d+)")
_AFL_EXECS_RE = re.compile(r"execs_per_sec\s*:\s*([\d.]+)")
_AFL_CORPUS_RE = re.compile(r"corpus_count\s*:\s*(\d+)")
_AFL_BITMAP_CVG_RE = re.compile(r"bitmap_cvg\s*:\s*([\d.]+)%?")
_AFL_EDGES_RE = re.compile(r"edges_found\s*:\s*(\d+)")
_AFL_SIGNAL_MAP = {
    "4": "SIGILL",
    "6": "SIGABRT",
    "7": "SIGBUS",
    "8": "SIGFPE",
    "11": "SIGSEGV",
}

# ASan / MSan / TSan / UBSan / Jazzer crash headers
_ASAN_HEADER_RE = re.compile(
    r"ERROR:\s*AddressSanitizer:\s*([\w\-]+)(?:\s+on\s+(?:unknown\s+)?address\s+(0x[0-9a-fA-F]+))?"
)
_ASAN_SUMMARY_RE = re.compile(r"SUMMARY:\s*AddressSanitizer:\s*([\w\-]+)")
_MSAN_HEADER_RE = re.compile(r"WARNING:\s*MemorySanitizer:\s*([\w\-]+)")
_TSAN_HEADER_RE = re.compile(r"WARNING:\s*ThreadSanitizer:\s*([\w\- ]+)")
_UBSAN_HEADER_RE = re.compile(r"runtime error:\s*([^\r\n]+)")
_JAZZER_HEADER_RE = re.compile(r"FuzzerSecurityIssue\w+:\s*([^\r\n]+)")
_DEADLY_RE = re.compile(r"(?:AddressSanitizer|MemorySanitizer|libFuzzer):\s*(?:DEADLYSIGNAL|deadly signal)")
_CMP_LINE_RE = re.compile(r"(?:\[(?:CMP(?:8|16|32|64)|STRCMP|MEMCMP)\]|^(?:CMP(?:8|16|32|64)|STRCMP|MEMCMP)\s+)")
_UNIT_WRITTEN_RE = re.compile(r"Test unit written to\s+([^\r\n]+)")
_FRAME_LINE_RE = re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\r\n]+)")
_HONGGFUZZ_STAT_RE = re.compile(r"Iterations:\s*(\d+).*?Speed:\s*(\d+)/sec.*?Edge cov:\s*(\d+)", re.I)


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
        if artifact_dir:
            self.artifact_dir = artifact_dir
        elif corpus_dir:
            self.artifact_dir = os.path.join(os.path.abspath(corpus_dir), "artifacts")
        else:
            import tempfile
            self.artifact_dir = tempfile.mkdtemp(prefix="artex_fuzz_artifacts_")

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
        self._bitmap_cvg: float = 0.0
        self._seen_afl_bitmap_cvg: bool = False
        self._total_execs: int = 0
        self._execs_per_sec: int = 0
        self._corpus_count: int = 0
        self._rss_mb: int = 0
        self._is_stagnated: bool = False
        self._stagnation_events: list = []

        # crash capture
        self._crashes: list = []
        self._seen_crash_sigs: set = set()
        self._seen_afl_crashes: set = set()
        self._seen_artifact_crashes: set = set()
        self._pending_crash_trace_lines: list = []
        self._active_crash: dict | None = None
        self._emitted_crash_idx: int = 0
        self._emitted_stag_idx: int = 0
        self._concolic_in_flight: bool = False
        self._last_concolic_ts: float = 0.0
        self._concolic_attempts: int = 0
        self._cmplog_scanned_files: set = set()
        self._last_stagnation_emit_ts: float = 0.0
        self._stderr_buffer: str = ""
        env_cmp = os.environ.get("ARTEX_CMP_LOG", "").strip()
        self._cmp_log_path: str = env_cmp if env_cmp else os.path.join(self.artifact_dir, "cmp_trace.log")

        # seeds injected & external disk sync markers
        self._seeds_injected: int = 0
        self._seed_marker_path: str = os.path.join(self.corpus_dir, ".artex_seed_injected") if self.corpus_dir else ""
        self._last_marker_mtime: float = 0.0
        self._known_corpus_files: set = set()
        if self.corpus_dir and os.path.isdir(self.corpus_dir):
            try:
                self._known_corpus_files = {
                    f for f in os.listdir(self.corpus_dir) if not f.startswith(".")
                }
                if os.path.exists(self._seed_marker_path):
                    self._last_marker_mtime = os.path.getmtime(self._seed_marker_path)
            except Exception:
                pass

        # thread-safety
        self._lock = threading.Lock()

    # ── build command ─────────────────────────────────────────────────

    def _build_jazzer_command(self) -> list:
        """Builds Jazzer CLI invocation with --cp=, --target_class=, and --custom_hooks=fuzz.sanitizers.ArtexSecurityHooks."""
        extra = list(self.extra_args or [])
        has_cp = any(a == "--cp" or a.startswith("--cp=") for a in extra)
        has_target = any(a == "--target_class" or a.startswith("--target_class=") for a in extra)
        has_hooks = any(a == "--custom_hooks" or a.startswith("--custom_hooks=") for a in extra)

        bin_str = str(self.binary or "").strip()
        bin_low = bin_str.lower()
        bin_dir = os.path.dirname(os.path.abspath(bin_str)) if bin_str else ""

        # Resolve classpath
        cp_parts = []
        env_cp = (os.environ.get("ARTEX_JAZZER_CP") or "").strip()
        if env_cp:
            cp_parts.append(env_cp)
        if bin_dir and bin_dir not in cp_parts:
            cp_parts.append(bin_dir)
        if bin_low.endswith(".jar") and bin_str not in cp_parts:
            cp_parts.append(bin_str)
        if self.artifact_dir and self.artifact_dir not in cp_parts and os.path.isdir(self.artifact_dir):
            cp_parts.append(self.artifact_dir)
        cp_val = os.pathsep.join([p for p in cp_parts if p]) or "."

        # Resolve target_class
        target_class = (os.environ.get("ARTEX_JAZZER_TARGET_CLASS") or "").strip()
        if not target_class and bin_str:
            base = os.path.basename(bin_str)
            if bin_low.endswith((".java", ".class")):
                stem = os.path.splitext(base)[0]
                pkg = ""
                if bin_low.endswith(".java") and os.path.isfile(bin_str):
                    try:
                        head = Path(bin_str).read_text(encoding="utf-8", errors="replace")[:4096]
                        pm = re.search(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;", head, re.MULTILINE)
                        if pm:
                            pkg = pm.group(1)
                    except Exception:
                        pass
                target_class = f"{pkg}.{stem}" if pkg else stem
            elif not base.lower().startswith("jazzer"):
                target_class = base

        # Resolve jazzer executable (native binary vs standalone jar + java)
        jazzer_bin = ""
        jazzer_jar = (os.environ.get("JAZZER_JAR") or "").strip()
        if not jazzer_jar:
            for cand in (
                os.path.join(os.environ.get("JAZZER_HOME", ""), "jazzer_standalone.jar"),
                "/opt/jazzer/jazzer_standalone.jar",
                "/usr/local/lib/jazzer_standalone.jar",
            ):
                if cand and os.path.isfile(cand):
                    jazzer_jar = cand
                    break

        if bin_low.endswith((".java", ".class", ".jar")) or (bin_str and os.path.basename(bin_str).lower() in ("java", "javac")):
            env_jbin = (os.environ.get("JAZZER_BIN") or "").strip()
            if env_jbin and os.path.isfile(env_jbin):
                jazzer_bin = env_jbin
            else:
                jazzer_bin = shutil.which("jazzer") or ""
        else:
            jazzer_bin = bin_str

        if jazzer_bin:
            cmd = [jazzer_bin]
        elif jazzer_jar and shutil.which("java"):
            cmd = ["java", "-cp", f"{cp_val}{os.pathsep}{jazzer_jar}", "com.code_intelligence.jazzer.Jazzer"]
        else:
            cmd = [bin_str or "jazzer"]

        if not has_cp:
            cmd.append(f"--cp={cp_val}")
        if not has_target and target_class:
            cmd.append(f"--target_class={target_class}")
        if not has_hooks and (os.environ.get("ARTEX_JAZZER_NO_CUSTOM_HOOKS") or "").strip() != "1":
            cmd.append("--custom_hooks=fuzz.sanitizers.ArtexSecurityHooks")

        cmd.append(f"-artifact_prefix={self.artifact_dir}/")
        if self.max_time > 0:
            cmd.append(f"-max_total_time={self.max_time}")
        if self.corpus_dir:
            cmd.append(self.corpus_dir)
        cmd.extend(extra)
        return cmd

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
            # Enable CMP value-profile + PC emission for real Sancov/CMP tracking
            cmd.append("-use_value_profile=1")
            cmd.append("-print_pcs=1")
            cmd.append("-print_final_stats=1")
            cmd.extend(self.extra_args)
            return cmd

        elif self.engine in ("afl", "afl++", "aflpp"):
            # AFL++ mode: primary (-M main) + external synced artex_injected secondary queue
            findings_dir = os.path.join(self.artifact_dir, "afl_findings")
            os.makedirs(findings_dir, exist_ok=True)
            os.makedirs(os.path.join(findings_dir, "artex_injected", "queue"), exist_ok=True)
            self._afl_findings_dir = findings_dir
            self._afl_stats_path = os.path.join(findings_dir, "main", "fuzzer_stats")
            self._afl_crashes_dir = os.path.join(findings_dir, "main", "crashes")
            cmd = [
                "afl-fuzz",
                "-M", "main",
                "-i", self.corpus_dir,
                "-o", findings_dir,
            ]
            if self.max_time > 0:
                cmd.extend(["-V", str(self.max_time)])
            if self.dict_path:
                cmd.extend(["-x", self.dict_path])
            cmd.append("--")
            cmd.append(self.binary)
            cmd.append("@@")
            cmd.extend(self.extra_args)
            return cmd

        elif self.engine == "honggfuzz":
            cmd = [
                "honggfuzz",
                "-P",
                "-i", self.corpus_dir,
                "-W", self.artifact_dir,
            ]
            if self.max_time > 0:
                cmd.extend(["--run_time", str(self.max_time)])
            if self.dict_path:
                cmd.extend(["-w", self.dict_path])
            cmd.extend(["--", self.binary, "___FILE___"])
            cmd.extend(self.extra_args)
            return cmd

        elif self.engine == "jazzer":
            return self._build_jazzer_command()

        elif self.engine == "protocol":
            from urllib.parse import urlparse
            proto_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "protocol_daemon.py")
            cmd = [
                sys.executable,
                proto_script,
                "--out-dir", self.artifact_dir,
                "--iterations", str(max(200, self.max_time * 10) if self.max_time > 0 else 500),
            ]
            has_host_arg = "--host" in self.extra_args
            has_port_arg = "--port" in self.extra_args
            has_proto_arg = "--proto" in self.extra_args
            parsed_host = ""
            parsed_port = ""
            parsed_proto = ""
            raw_target = str(self.binary or "").strip()
            if "://" in raw_target:
                u = urlparse(raw_target)
                parsed_host = u.hostname or ""
                if u.port:
                    parsed_port = str(u.port)
                elif u.scheme == "https":
                    parsed_port = "443"
                elif u.scheme == "http":
                    parsed_port = "80"
                if u.scheme in ("tcp", "udp"):
                    parsed_proto = u.scheme
            elif raw_target:
                if raw_target.startswith("[") and "]:" in raw_target:
                    h_part, _, p_part = raw_target.rpartition(":")
                    parsed_host = h_part.strip("[]")
                    if p_part.isdigit():
                        parsed_port = p_part
                elif ":" in raw_target:
                    h_part, _, p_part = raw_target.rpartition(":")
                    parsed_host = h_part
                    if p_part.isdigit():
                        parsed_port = p_part
                else:
                    parsed_host = raw_target
            if not has_host_arg:
                cmd.extend(["--host", parsed_host or "127.0.0.1"])
            if not has_port_arg and parsed_port:
                cmd.extend(["--port", parsed_port])
            if not has_proto_arg and parsed_proto:
                cmd.extend(["--proto", parsed_proto])
            if "--stream" not in self.extra_args:
                cmd.append("--stream")
            if "--plateau-timeout" not in self.extra_args and self.plateau_timeout > 0:
                cmd.extend(["--plateau-timeout", str(max(1, int(self.plateau_timeout)))])
            cmd.extend(self.extra_args)
            return cmd

        else:
            raise ValueError(f"Unsupported fuzzing engine: {self.engine}")

    # ── start / stop ──────────────────────────────────────────────────

    def start(self):
        """Launch the fuzzer subprocess and start telemetry monitoring."""
        if not str(self.binary or "").strip():
            return {"session_id": self.session_id, "status": "error", "error": "binary path is required"}
        cmd = self._build_command()
        target_env = os.environ.copy()
        if not target_env.get("ARTEX_CMP_LOG"):
            target_env["ARTEX_CMP_LOG"] = self._cmp_log_path
        else:
            self._cmp_log_path = target_env["ARTEX_CMP_LOG"]

        popen_kw = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "env": target_env,
            "bufsize": 0,
        }
        if sys.platform == "win32":
            popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        else:
            popen_kw["start_new_session"] = True
        self.proc = subprocess.Popen(cmd, **popen_kw)
        self.pid = self.proc.pid
        # Launch
        self.started_at = time.time()
        self.is_running = True
        self._last_new_cov_time = self.started_at
        self.save_state()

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

        # AFL++ stats & crash directory poller thread
        if self.engine in ("afl", "afl++", "aflpp"):
            self._afl_thread = threading.Thread(
                target=self._poll_afl_stats, daemon=True, name=f"fuzz-afl-{self.session_id}"
            )
            self._afl_thread.start()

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
        """Gracefully terminate the fuzzer process tree."""
        self.stop_requested = True
        wait_stop = max(1.0, 10.0 * _resolve_timeout_scale())
        wait_kill = max(1.0, 5.0 * _resolve_timeout_scale())
        if self.proc and self.proc.poll() is None:
            try:
                if sys.platform == "win32":
                    try:
                        subprocess.run(
                            ["taskkill", "/PID", str(self.proc.pid), "/T", "/F"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=wait_kill,
                        )
                    except Exception:
                        self.proc.terminate()
                else:
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                    except Exception:
                        self.proc.terminate()
                self.proc.wait(timeout=wait_stop)
            except subprocess.TimeoutExpired:
                if sys.platform != "win32":
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    except Exception:
                        self.proc.kill()
                else:
                    self.proc.kill()
                try:
                    self.proc.wait(timeout=wait_kill)
                except Exception:
                    pass

        self._flush_active_crash(force=True)
        with self._lock:
            self.is_running = False
            self.stopped_at = time.time()
            self.exit_code = self.proc.returncode if self.proc else None
        self.save_state()

        return self.get_summary()

    def save_state(self):
        """Persist session telemetry & lifecycle metadata safely to disk for cross-process control."""
        try:
            state_dir = _state_store_dir()
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
            path = os.path.join(state_dir, f"{_safe_sid(self.session_id)}.json")
            state_doc = self.get_status()
            state_doc["binary"] = self.binary
            state_doc["corpus_dir"] = self.corpus_dir
            state_doc["artifact_dir"] = self.artifact_dir
            state_doc["dict_path"] = self.dict_path
            state_doc["max_time"] = self.max_time
            state_doc["plateau_timeout"] = self.plateau_timeout
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(state_doc, f, indent=2)
        except Exception:
            pass

    def pop_pending_events(self) -> list:
        """Return newly recorded stagnation/crash events without clearing summary history."""
        events = []
        with self._lock:
            while self._emitted_stag_idx < len(self._stagnation_events):
                events.append(self._stagnation_events[self._emitted_stag_idx].to_dict())
                self._emitted_stag_idx += 1
            while self._emitted_crash_idx < len(self._crashes):
                events.append(self._crashes[self._emitted_crash_idx].to_dict())
                self._emitted_crash_idx += 1
        return events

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
            self._flush_active_crash(force=True)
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
        """Parse a libFuzzer, AFL++, Honggfuzz, or protocol_daemon NDJSON telemetry line."""
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                evt = json.loads(stripped)
            except Exception:
                evt = None
            if isinstance(evt, dict):
                ev_type = evt.get("event")
                if ev_type == "CRASH_DETECTED":
                    self._record_detected_crash(
                        str(evt.get("crash_type") or "protocol-crash"),
                        str(evt.get("fault_address") or ""),
                        str(evt.get("trace_excerpt") or stripped),
                        crash_input_path=str(evt.get("crash_input_path") or ""),
                    )
                    return
                if ev_type == "STAGNATION_EVENT":
                    lc = evt.get("last_coverage") or {}
                    snap = CoverageSnapshot(
                        timestamp=time.time(),
                        total_execs=int(lc.get("total_execs") or self._total_execs),
                        edge_cov=int(lc.get("edge_cov") or self._peak_coverage),
                        feature_cov=self._peak_features,
                        corpus_count=int(lc.get("corpus_count") or self._corpus_count),
                        execs_per_sec=self._execs_per_sec,
                        rss_mb=self._rss_mb,
                        event_tag="STAGNATION",
                    )
                    stag_evt = StagnationEvent(
                        snap,
                        float(evt.get("stagnation_seconds") or self.plateau_timeout),
                        str(evt.get("corpus_dir") or self.corpus_dir),
                    )
                    with self._lock:
                        self._is_stagnated = True
                        self._stagnation_events.append(stag_evt)
                    return
                if "total_execs" in evt or "current_coverage" in evt:
                    now_ts = time.time()
                    with self._lock:
                        if "total_execs" in evt:
                            self._total_execs = int(evt["total_execs"])
                        if "execs_per_sec" in evt:
                            self._execs_per_sec = int(float(evt["execs_per_sec"]))
                        if "corpus_count" in evt:
                            self._corpus_count = int(evt["corpus_count"])
                        cov_val = int(evt.get("current_coverage") or 0)
                        if cov_val > self._peak_coverage:
                            self._peak_coverage = cov_val
                            self._last_new_cov_time = now_ts
                            self._is_stagnated = False
                        self._coverage_history.append(CoverageSnapshot(
                            timestamp=now_ts,
                            total_execs=self._total_execs,
                            edge_cov=self._peak_coverage,
                            feature_cov=self._peak_features,
                            corpus_count=self._corpus_count,
                            execs_per_sec=self._execs_per_sec,
                            rss_mb=self._rss_mb,
                            event_tag="PROTOCOL",
                        ))
                    return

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
            bm = _AFL_BITMAP_CVG_RE.search(line)
            if bm:
                with self._lock:
                    cvg_pct = float(bm.group(1))
                    self._bitmap_cvg = cvg_pct
                    self._seen_afl_bitmap_cvg = True
                    scaled_edges = max(1, int(round(cvg_pct * 655.36))) if cvg_pct > 0 else 0
                    if scaled_edges > self._peak_coverage:
                        self._peak_coverage = scaled_edges
                        self._last_new_cov_time = time.time()
                        self._is_stagnated = False
            edm = _AFL_EDGES_RE.search(line)
            if edm:
                with self._lock:
                    self._seen_afl_bitmap_cvg = True
                    ec = int(edm.group(1))
                    if ec > self._peak_coverage:
                        self._peak_coverage = ec
                        self._last_new_cov_time = time.time()
                        self._is_stagnated = False
            pm = _AFL_PATHS_RE.search(line)
            if pm:
                with self._lock:
                    new_paths = int(pm.group(1))
                    self._corpus_count = max(self._corpus_count, new_paths)
                    if not self._seen_afl_bitmap_cvg and new_paths > self._peak_coverage:
                        self._peak_coverage = new_paths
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

        if self.engine == "honggfuzz":
            hm = _HONGGFUZZ_STAT_RE.search(line)
            if hm:
                with self._lock:
                    self._total_execs = int(hm.group(1))
                    self._execs_per_sec = int(hm.group(2))
                    ecov = int(hm.group(3))
                    if ecov > self._peak_coverage:
                        self._peak_coverage = ecov
                        self._last_new_cov_time = time.time()
                        self._is_stagnated = False

        if _CMP_LINE_RE.search(line):
            try:
                os.makedirs(os.path.dirname(self._cmp_log_path), exist_ok=True)
                with open(self._cmp_log_path, "a", encoding="utf-8") as cf:
                    cf.write(line + "\n")
            except Exception:
                pass

    def _poll_afl_stats(self):
        """Poll AFL++ default/fuzzer_stats and default/crashes on disk."""
        stats_path = getattr(self, "_afl_stats_path", "")
        crashes_dir = getattr(self, "_afl_crashes_dir", "")
        while True:
            with self._lock:
                if not self.is_running or self.stop_requested:
                    break
            if stats_path and os.path.isfile(stats_path):
                try:
                    txt = Path(stats_path).read_text(encoding="utf-8", errors="replace")
                    for ln in txt.splitlines():
                        self._process_telemetry_line(ln)
                        m_exec = re.match(r"execs_done\s*:\s*(\d+)", ln)
                        if m_exec:
                            with self._lock:
                                self._total_execs = int(m_exec.group(1))
                except Exception:
                    pass
            if crashes_dir and os.path.isdir(crashes_dir):
                try:
                    for fn in sorted(os.listdir(crashes_dir)):
                        if fn == "README.txt" or fn in self._seen_afl_crashes:
                            continue
                        self._seen_afl_crashes.add(fn)
                        cpath = os.path.join(crashes_dir, fn)
                        crash_type, fault_addr, trace_excerpt = self._triage_afl_crash_file(fn, cpath)
                        evt = CrashEvent(crash_type, fault_addr, trace_excerpt, cpath)
                        with self._lock:
                            self._crashes.append(evt)
                except Exception:
                    pass
            time.sleep(1.0)

    def _triage_afl_crash_file(self, fname: str, cpath: str) -> tuple:
        """Replay captured AFL++ crash input to extract real ASan/signal fault address and stack trace."""
        sig_m = re.search(r"sig:(\d+)", fname)
        sig_num = sig_m.group(1).lstrip("0") or sig_m.group(1) if sig_m else ""
        sig_name = _AFL_SIGNAL_MAP.get(sig_num, f"SIG{sig_num}" if sig_num else "afl-crash")
        crash_type = sig_name
        fault_addr = ""
        trace_excerpt = f"AFL++ crash file captured: {fname}"
        if not self.binary or not os.path.isfile(cpath):
            return crash_type, fault_addr, trace_excerpt
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
        try:
            res = subprocess.run(
                [self.binary, cpath],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=3,
            )
            combined = (res.stderr or b"").decode("utf-8", errors="replace")
            if not combined.strip():
                combined = (res.stdout or b"").decode("utf-8", errors="replace")
            if not combined.strip() and res.returncode == 0:
                with open(cpath, "rb") as cf:
                    raw_in = cf.read(65536)
                res = subprocess.run(
                    [self.binary],
                    input=raw_in,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    timeout=3,
                )
                combined = (res.stderr or b"").decode("utf-8", errors="replace")
            if combined.strip():
                trace_excerpt = combined[-MAX_CRASH_TRACE_BYTES:]
                if (am := _ASAN_HEADER_RE.search(combined)):
                    crash_type = am.group(1)
                    fault_addr = am.group(2) or ""
                elif (ms := _MSAN_HEADER_RE.search(combined)):
                    crash_type = "msan-" + ms.group(1)
                elif (ub := _UBSAN_HEADER_RE.search(combined)):
                    crash_type = "ubsan-" + ub.group(1).split(",")[0].strip().replace(" ", "-")[:40]
                if not fault_addr:
                    addr_m = re.search(r"(?:on\s+(?:unknown\s+)?address|fault(?:ing)?\s+addr(?:ess)?)\s+(0x[0-9a-fA-F]+)", combined)
                    if addr_m:
                        fault_addr = addr_m.group(1)
        except Exception:
            pass
        return crash_type, fault_addr, trace_excerpt

    def _dedup_signature(self, crash_type: str, trace: str, fault_addr: str = "") -> str:
        frames = _FRAME_LINE_RE.findall(trace)[:3]
        norm_frames = []
        for fr in frames:
            norm_frames.append(re.sub(r"\+0x[0-9a-fA-F]+|0x[0-9a-fA-F]+", "<ADDR>", fr.strip()))
        if norm_frames:
            key = f"{crash_type}|{'|'.join(norm_frames)}"
        else:
            tail_hash = hashlib.sha256((trace or "").encode("utf-8", errors="replace")).hexdigest()[:12]
            key = f"{crash_type}|{fault_addr}|{tail_hash}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

    def _record_detected_crash(self, crash_type: str, fault_addr: str, trace: str, crash_input_path: str = ""):
        trace_clipped = _clip_trace(trace)
        sig = self._dedup_signature(crash_type, trace_clipped, fault_addr=fault_addr)
        with self._lock:
            if sig in self._seen_crash_sigs:
                return
            self._seen_crash_sigs.add(sig)
        crash_input = crash_input_path or self._find_latest_crash_input()
        if crash_input:
            with self._lock:
                self._seen_artifact_crashes.add(os.path.abspath(crash_input))
        evt = CrashEvent(crash_type, fault_addr, trace_clipped, crash_input)
        with self._lock:
            self._crashes.append(evt)

    def _flush_active_crash(self, force: bool = False):
        pending = None
        with self._lock:
            ac = self._active_crash
            if not ac:
                return
            age = time.monotonic() - ac.get("started_at", 0.0)
            if force or ac.get("unit_seen") or (ac.get("summary_seen") and age >= 0.2) or age >= 1.5 or len(ac["lines"]) >= 64:
                pending = ac
                self._active_crash = None
        if pending:
            full_trace = "\n".join(pending["lines"])
            self._record_detected_crash(
                pending["crash_type"],
                pending["fault_address"],
                full_trace,
                crash_input_path=pending.get("crash_input_path", ""),
            )

    def _check_crash_in_line(self, line: str):
        """Buffer ASan/MSan/TSan/UBSan/Jazzer/DEADLYSIGNAL traces until stack frames & artifact path arrive."""
        with self._lock:
            self._stderr_buffer += line + "\n"
            if len(self._stderr_buffer) > MAX_CRASH_TRACE_BYTES * 2:
                self._stderr_buffer = self._stderr_buffer[-MAX_CRASH_TRACE_BYTES:]

        header_info = None
        if (m := _ASAN_HEADER_RE.search(line)):
            header_info = (m.group(1), m.group(2) or "")
        elif (ms := _MSAN_HEADER_RE.search(line)):
            header_info = ("msan-" + ms.group(1), "")
        elif (ts := _TSAN_HEADER_RE.search(line)):
            header_info = ("tsan-" + ts.group(1).strip().lower().replace(" ", "-"), "")
        elif (ub := _UBSAN_HEADER_RE.search(line)):
            header_info = ("ubsan-" + ub.group(1).split(",")[0].strip().replace(" ", "-")[:40], "")
        elif (jz := _JAZZER_HEADER_RE.search(line)):
            header_info = ("jazzer-security-issue", jz.group(1)[:64])
        elif _DEADLY_RE.search(line):
            header_info = ("deadly-signal", "")

        if header_info is not None:
            self._flush_active_crash(force=True)
            with self._lock:
                self._active_crash = {
                    "crash_type": header_info[0],
                    "fault_address": header_info[1],
                    "lines": [line],
                    "crash_input_path": "",
                    "summary_seen": False,
                    "unit_seen": False,
                    "started_at": time.monotonic(),
                }
            return

        flush_now = False
        with self._lock:
            ac = self._active_crash
            if ac is not None:
                ac["lines"].append(line)
                if (um := _UNIT_WRITTEN_RE.search(line)):
                    ac["crash_input_path"] = um.group(1).strip()
                    ac["unit_seen"] = True
                    flush_now = True
                elif _ASAN_SUMMARY_RE.search(line) or "==ABORTING" in line:
                    ac["summary_seen"] = True
                elif len(ac["lines"]) >= 64:
                    flush_now = True
        if flush_now:
            self._flush_active_crash(force=True)
        elif (sm := _ASAN_SUMMARY_RE.search(line)):
            with self._lock:
                has_active = self._active_crash is not None
                trace = self._stderr_buffer[-MAX_CRASH_TRACE_BYTES:]
            if not has_active:
                self._record_detected_crash(sm.group(1), "", trace)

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

    def _watch_incremental_crashes_and_concolic(self):
        """Watch artifact_dir for newly created crash-* artifacts and ingest concolic/driller seeds."""
        if self.artifact_dir and os.path.isdir(self.artifact_dir):
            try:
                for fn in sorted(os.listdir(self.artifact_dir)):
                    if not (fn.startswith("crash-") or fn.startswith("leak-") or fn.startswith("oom-")):
                        continue
                    if fn.endswith(".txt"):
                        continue
                    fpath = os.path.abspath(os.path.join(self.artifact_dir, fn))
                    if not os.path.isfile(fpath):
                        continue
                    with self._lock:
                        already = fpath in self._seen_artifact_crashes
                    if not already:
                        with self._lock:
                            self._seen_artifact_crashes.add(fpath)
                        if os.path.isfile(fpath + ".txt"):
                            trace_txt = Path(fpath + ".txt").read_text(encoding="utf-8", errors="replace")
                        else:
                            trace_txt = f"Artifact crash file detected: {fn}"
                        self._record_detected_crash("artifact-crash", "", trace_txt, crash_input_path=fpath)
            except Exception:
                pass

        self._watch_cmplog_companion()

        # Auto-ingest concolic/driller seeds produced externally or via ARTEX_DRILLER_SEEDS_DIR
        seed_dirs = []
        env_driller = (os.environ.get("ARTEX_DRILLER_SEEDS_DIR") or "").strip()
        if env_driller:
            seed_dirs.append(env_driller)
        if self.artifact_dir:
            seed_dirs.append(os.path.join(self.artifact_dir, "auto_driller_seeds"))
        if self.corpus_dir:
            seed_dirs.append(os.path.join(os.path.dirname(os.path.abspath(self.corpus_dir)), "driller_frontier"))
        for sd in seed_dirs:
            if not sd or not os.path.isdir(sd):
                continue
            try:
                for fn in sorted(os.listdir(sd)):
                    if fn.startswith(".") or fn.endswith(".json"):
                        continue
                    sp = os.path.join(sd, fn)
                    if not os.path.isfile(sp):
                        continue
                    dst_name = f"concolic_{fn}"
                    with self._lock:
                        known = dst_name in self._known_corpus_files
                    if known or not self.corpus_dir:
                        continue
                    raw = Path(sp).read_bytes()
                    if raw:
                        dst_path = os.path.join(self.corpus_dir, dst_name)
                        with open(dst_path, "wb") as df:
                            df.write(raw)
                        with self._lock:
                            self._known_corpus_files.add(dst_name)
                            self._seeds_injected += 1
            except Exception:
                pass

    def _discover_cmplog_binary(self) -> str:
        env_cmp_bin = (os.environ.get("ARTEX_CMPLOG_BINARY") or "").strip()
        if env_cmp_bin and os.path.isfile(env_cmp_bin):
            return env_cmp_bin
        if not self.binary or not os.path.isfile(self.binary):
            return ""
        b_abs = os.path.abspath(self.binary)
        b_dir = os.path.dirname(b_abs)
        b_name = os.path.basename(b_abs)
        stem, ext = os.path.splitext(b_name)
        cands = []
        if stem.endswith("_bin"):
            cands.append(os.path.join(b_dir, f"{stem[:-4]}_cmplog_bin{ext}"))
        cands.extend([
            os.path.join(b_dir, f"{stem}_cmplog{ext}"),
            f"{b_abs}_cmplog",
            f"{b_abs}.cmplog",
        ])
        for c in cands:
            if c != b_abs and os.path.isfile(c):
                return c
        return ""

    def _watch_cmplog_companion(self):
        """Runs companion CMPLog binary over newly discovered corpus seeds so ARTEX_CMP_LOG populates live."""
        if self.engine != "libfuzzer" or not self.corpus_dir or not os.path.isdir(self.corpus_dir):
            return
        cmplog_bin = self._discover_cmplog_binary()
        if not cmplog_bin:
            return
        try:
            new_seeds = []
            for fn in sorted(os.listdir(self.corpus_dir)):
                if fn.startswith(".") or fn in self._cmplog_scanned_files:
                    continue
                fp = os.path.join(self.corpus_dir, fn)
                if os.path.isfile(fp):
                    new_seeds.append((fn, fp))
                    if len(new_seeds) >= 16:
                        break
            if not new_seeds:
                return
            os.makedirs(os.path.dirname(self._cmp_log_path), exist_ok=True)
            env = os.environ.copy()
            env["ARTEX_CMP_LOG"] = self._cmp_log_path
            env["ASAN_OPTIONS"] = "detect_leaks=0"
            subprocess.run(
                [cmplog_bin] + [fp for _, fp in new_seeds],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                timeout=max(2.0, 5.0 * _resolve_timeout_scale()),
            )
            for fn, _ in new_seeds:
                self._cmplog_scanned_files.add(fn)
        except Exception:
            pass

    def _discover_target_sinks_json(self) -> str:
        env_ts = (os.environ.get("ARTEX_TARGET_SINKS_JSON") or "").strip()
        if env_ts and os.path.isfile(env_ts):
            return os.path.abspath(env_ts)
        cands = []
        for base in (
            self.artifact_dir,
            os.path.dirname(self.artifact_dir) if self.artifact_dir else "",
            os.path.dirname(os.path.abspath(self.corpus_dir)) if self.corpus_dir else "",
            os.path.dirname(os.path.abspath(self.binary)) if self.binary else "",
        ):
            if not base:
                continue
            cands.append(os.path.join(base, "target_sinks.json"))
            cands.append(os.path.join(base, ".artex_cpg", "target_sinks.json"))
        for c in cands:
            if c and os.path.isfile(c):
                return os.path.abspath(c)
        return ""

    def _generate_coverage_bitmap_json(self) -> str:
        env_bm = (os.environ.get("ARTEX_COVERAGE_BITMAP") or "").strip()
        if env_bm and os.path.isfile(env_bm):
            return os.path.abspath(env_bm)
        out_bm = os.path.join(self.artifact_dir, "coverage_bitmap.json")
        try:
            import coverage_bitmap_engine as cbe
            extractor = cbe.CoverageExtractor(self.binary)
            if self.corpus_dir and os.path.isdir(self.corpus_dir):
                bm, _ = extractor.evaluate_corpus(self.corpus_dir)
                doc = bm.to_dict()
            else:
                doc = cbe.CoverageBitmap().to_dict()
            os.makedirs(self.artifact_dir, exist_ok=True)
            with open(out_bm, "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=2)
            return out_bm
        except Exception:
            return out_bm if os.path.isfile(out_bm) else ""

    def _build_concolic_command(self, concolic_script: str, out_dir: str, timeout_sec: int, target_sinks: str = "", cov_bitmap: str = "") -> list:
        cmd = [
            sys.executable,
            concolic_script,
            "--binary", self.binary,
            "--out-dir", out_dir,
            "--max-seeds", "4",
            "--timeout", str(max(5, int(timeout_sec))),
        ]
        if self.corpus_dir and os.path.isdir(self.corpus_dir) and any(
            os.path.isfile(os.path.join(self.corpus_dir, fn)) and not fn.startswith(".")
            for fn in os.listdir(self.corpus_dir)
        ):
            cmd.extend(["--corpus-dir", self.corpus_dir])
        if target_sinks:
            cmd.extend(["--target-sinks", target_sinks])
        if cov_bitmap:
            cmd.extend(["--coverage-bitmap", cov_bitmap])
        return cmd

    def _trigger_auto_concolic_on_stagnation(self):
        """Continuously/recurrently invokes directed concolic_engine.py --target-sinks --coverage-bitmap on plateau."""
        if (os.environ.get("ARTEX_AUTO_CONCOLIC") or "").strip().lower() in ("0", "false", "no", "off"):
            return
        if not self.binary or not os.path.isfile(self.binary) or not self.corpus_dir:
            return
        concolic_script = os.path.abspath(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "forge", "scripts", "concolic_engine.py")
        )
        if not os.path.isfile(concolic_script):
            return

        now = time.time()
        cooldown = max(2.0, min(30.0, float(self.plateau_timeout or DEFAULT_PLATEAU_TIMEOUT)))
        with self._lock:
            if self._concolic_in_flight:
                return
            if self._last_concolic_ts > 0 and (now - self._last_concolic_ts) < cooldown:
                return
            self._concolic_in_flight = True
            self._last_concolic_ts = now
            self._concolic_attempts += 1
            attempt_no = self._concolic_attempts

        out_dir = os.path.join(self.artifact_dir, "auto_driller_seeds")
        target_sinks = self._discover_target_sinks_json()
        cov_bitmap = self._generate_coverage_bitmap_json()

        def _worker():
            try:
                tout = max(5.0, 20.0 * _resolve_timeout_scale())
                cmd = self._build_concolic_command(
                    concolic_script,
                    out_dir,
                    max(5, int(tout - 2)),
                    target_sinks=target_sinks,
                    cov_bitmap=cov_bitmap,
                )
                subprocess.run(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=tout,
                )
            except Exception:
                pass
            finally:
                with self._lock:
                    self._concolic_in_flight = False

        threading.Thread(target=_worker, daemon=True, name=f"fuzz-concolic-{self.session_id}-{attempt_no}").start()

    def _plateau_detector(self):
        """Background thread: periodically checks for coverage stagnation & watches incremental artifacts."""
        while True:
            time.sleep(TELEMETRY_POLL_INTERVAL)
            self._flush_active_crash(force=False)
            self._watch_incremental_crashes_and_concolic()
            # Detect external seed injections written directly to corpus_dir (e.g. Go FuzzManager.InjectSeed)
            external_added = []
            marker_updated = False
            if self.corpus_dir and os.path.isdir(self.corpus_dir):
                try:
                    if self._seed_marker_path and os.path.exists(self._seed_marker_path):
                        mt = os.path.getmtime(self._seed_marker_path)
                        if mt > self._last_marker_mtime:
                            self._last_marker_mtime = mt
                            marker_updated = True
                    cur_files = {
                        f for f in os.listdir(self.corpus_dir) if not f.startswith(".")
                    }
                    new_names = sorted(cur_files - self._known_corpus_files)
                    if new_names:
                        external_added = new_names
                        self._known_corpus_files = cur_files
                except Exception:
                    pass
            should_trigger_concolic = False
            with self._lock:
                if not self.is_running or self.stop_requested:
                    break
                if marker_updated or external_added:
                    if external_added:
                        if self.engine in ("afl", "afl++", "aflpp"):
                            sync_q = os.path.join(
                                getattr(self, "_afl_findings_dir", os.path.join(self.artifact_dir, "afl_findings")),
                                "artex_injected",
                                "queue",
                            )
                            try:
                                os.makedirs(sync_q, exist_ok=True)
                                for ext_name in external_added:
                                    src_p = os.path.join(self.corpus_dir, ext_name)
                                    if os.path.isfile(src_p):
                                        sync_id = self._seeds_injected % 999999
                                        tag = re.sub(r"[^A-Za-z0-9_.-]", "_", ext_name)[:24]
                                        sync_name = f"id_{sync_id:06d},src_artex_ext_{tag}" if sys.platform == "win32" else f"id:{sync_id:06d},src:artex_ext_{tag}"
                                        dst_p = os.path.join(sync_q, sync_name)
                                        if not os.path.exists(dst_p):
                                            with open(src_p, "rb") as sf, open(dst_p, "wb") as df:
                                                df.write(sf.read())
                                        self._seeds_injected += 1
                            except Exception:
                                self._seeds_injected += len(external_added)
                        else:
                            self._seeds_injected += len(external_added)
                    elif marker_updated:
                        self._seeds_injected += 1
                    # External seed arrival alone must NOT clear _is_stagnated or reset
                    # _last_new_cov_time unless real edge coverage actually increases.

                now = time.time()
                base_ts = self._last_new_cov_time or self.started_at or now
                elapsed_since_new = now - base_ts
                if self.plateau_timeout > 0 and elapsed_since_new >= self.plateau_timeout:
                    if not self._is_stagnated:
                        self._is_stagnated = True
                        self._last_stagnation_emit_ts = now
                        last_snap = (
                            self._coverage_history[-1]
                            if self._coverage_history
                            else None
                        )
                        evt = StagnationEvent(
                            last_snap, elapsed_since_new, self.corpus_dir
                        )
                        self._stagnation_events.append(evt)
                    elif (now - self._last_stagnation_emit_ts) >= max(5.0, float(self.plateau_timeout)):
                        self._last_stagnation_emit_ts = now
                        last_snap = (
                            self._coverage_history[-1]
                            if self._coverage_history
                            else None
                        )
                        evt = StagnationEvent(
                            last_snap, elapsed_since_new, self.corpus_dir
                        )
                        self._stagnation_events.append(evt)
                    should_trigger_concolic = True
                elif self._is_stagnated:
                    should_trigger_concolic = True
            if should_trigger_concolic:
                self._trigger_auto_concolic_on_stagnation()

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

        # Mirror injected seed into AFL++ secondary-sync queue so live afl-fuzz picks it up immediately.
        if self.engine in ("afl", "afl++", "aflpp"):
            sync_q = os.path.join(getattr(self, "_afl_findings_dir", os.path.join(self.artifact_dir, "afl_findings")), "artex_injected", "queue")
            try:
                os.makedirs(sync_q, exist_ok=True)
                sync_id = (self._seeds_injected % 999999)
                sync_name = f"id_{sync_id:06d},src_artex_{tag}" if sys.platform == "win32" else f"id:{sync_id:06d},src:artex_{tag}"
                sync_file = os.path.join(sync_q, sync_name)
                with open(sync_file, "wb") as sf:
                    sf.write(seed_data)
            except Exception:
                pass

        with self._lock:
            self._seeds_injected += 1
            if fname:
                self._known_corpus_files.add(fname)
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
                "bitmap_cvg": round(self._bitmap_cvg, 2),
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


# ─── Session Registry (in-memory + disk-persisted recovery) ────────────────

_sessions: dict = {}
_sessions_lock = threading.Lock()


def _safe_sid(sid: str) -> str:
    return "".join(c for c in str(sid) if c.isalnum() or c in ("_", "-")) or "session"


def _state_store_dir() -> str:
    base = os.environ.get("ARTEX_FUZZ_STATE_DIR") or os.path.join(os.path.expanduser("~"), ".artex_fuzz_sessions")
    return os.path.abspath(base)


def register_session(session: FuzzSession):
    with _sessions_lock:
        _sessions[session.session_id] = session
    session.save_state()


def get_session(session_id: str) -> FuzzSession:
    with _sessions_lock:
        return _sessions.get(session_id)


def get_persisted_status(session_id: str) -> dict:
    s = get_session(session_id)
    if s is not None:
        return s.get_status()
    path = os.path.join(_state_store_dir(), f"{_safe_sid(session_id)}.json")
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return None


def remove_session(session_id: str):
    with _sessions_lock:
        _sessions.pop(session_id, None)
    path = os.path.join(_state_store_dir(), f"{_safe_sid(session_id)}.json")
    if os.path.exists(path):
        try:
            os.remove(path)
        except Exception:
            pass


def list_sessions() -> list:
    items = {}
    state_dir = _state_store_dir()
    if os.path.isdir(state_dir):
        for fn in os.listdir(state_dir):
            if fn.endswith(".json"):
                try:
                    with open(os.path.join(state_dir, fn), "r", encoding="utf-8") as f:
                        rec = json.load(f)
                        if isinstance(rec, dict) and rec.get("session_id"):
                            items[rec["session_id"]] = rec
                except Exception:
                    pass
    with _sessions_lock:
        for sid, s in _sessions.items():
            items[sid] = s.get_status()
    return list(items.values())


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
    st = get_persisted_status(args.session_id)
    if not st:
        print(json.dumps({"error": f"No session with id {args.session_id}"}))
        sys.exit(1)
    print(json.dumps(st, indent=2))


def cmd_inject(args):
    if args.seed_file:
        with open(args.seed_file, "rb") as f:
            data = f.read()
    elif args.seed_hex:
        data = bytes.fromhex(args.seed_hex)
    elif args.seed_data:
        data = args.seed_data.encode("utf-8")
    else:
        data = sys.stdin.buffer.read()

    s = get_session(args.session_id)
    if s is not None:
        result = s.inject_seed(data, label=args.label or "")
        print(json.dumps(result, indent=2))
        return

    persisted = get_persisted_status(args.session_id)
    if not persisted or not persisted.get("corpus_dir"):
        print(json.dumps({"error": f"No session with id {args.session_id}"}))
        sys.exit(1)

    corpus_dir = persisted["corpus_dir"]
    os.makedirs(corpus_dir, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()[:16]
    tag = (args.label or "injected").replace(" ", "_")[:32]
    seed_path = os.path.join(corpus_dir, f"seed_{tag}_{digest}")
    with open(seed_path, "wb") as f:
        f.write(data)
    marker_path = os.path.join(corpus_dir, ".artex_seed_injected")
    with open(marker_path, "w", encoding="utf-8") as mf:
        mf.write(f"{time.time_ns()}|{tag}\n")
    eng = str(persisted.get("engine") or "").lower()
    art_dir = persisted.get("artifact_dir") or os.path.join(os.path.abspath(corpus_dir), "artifacts")
    if eng in ("afl", "afl++", "aflpp"):
        sync_q = os.path.join(art_dir, "afl_findings", "artex_injected", "queue")
        try:
            os.makedirs(sync_q, exist_ok=True)
            idx_num = int(persisted.get("seeds_injected") or 0) % 999999
            sync_name = f"id_{idx_num:06d},src_artex_{tag}" if sys.platform == "win32" else f"id:{idx_num:06d},src:artex_{tag}"
            with open(os.path.join(sync_q, sync_name), "wb") as sf:
                sf.write(data)
        except Exception:
            pass
    print(json.dumps({
        "status": "injected",
        "session_id": args.session_id,
        "seed_path": seed_path,
        "seed_size": len(data),
        "seed_sha256": digest,
    }, indent=2))


def cmd_stop(args):
    s = get_session(args.session_id)
    if s is not None:
        summary = s.stop()
        remove_session(args.session_id)
        print(json.dumps(summary, indent=2))
        return

    persisted = get_persisted_status(args.session_id)
    if not persisted:
        print(json.dumps({"error": f"No session with id {args.session_id}"}))
        sys.exit(1)

    pid = int(persisted.get("pid") or 0)
    if pid > 0:
        try:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            else:
                os.kill(pid, signal.SIGTERM)
        except Exception:
            pass
    persisted["is_running"] = False
    persisted["status"] = "stopped"
    remove_session(args.session_id)
    print(json.dumps(persisted, indent=2))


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

    def _handle_sig(_signum, _frame):
        session.stop_requested = True

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_sig)
            except Exception:
                pass

    result = session.start()
    _emit_event(result)

    try:
        while session.is_running and not session.stop_requested:
            time.sleep(TELEMETRY_POLL_INTERVAL)
            for evt in session.pop_pending_events():
                _emit_event(evt)
            if session.proc and session.proc.poll() is not None:
                session._flush_active_crash(force=True)
                for evt in session.pop_pending_events():
                    _emit_event(evt)
                with session._lock:
                    session.is_running = False
                    session.stopped_at = time.time()
                    session.exit_code = session.proc.returncode
                break
    except KeyboardInterrupt:
        pass

    summary = session.stop()
    for evt in session.pop_pending_events():
        _emit_event(evt)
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
    p_start.add_argument("--engine", default="libfuzzer", choices=["libfuzzer", "afl", "afl++", "aflpp", "honggfuzz", "jazzer", "protocol"])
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
    p_oneshot.add_argument("--engine", default="libfuzzer", choices=["libfuzzer", "afl", "afl++", "aflpp", "honggfuzz", "jazzer", "protocol"])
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
