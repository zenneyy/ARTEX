import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import coverage_bitmap_engine  # noqa: E402
import fuzz_daemon  # noqa: E402
import protocol_daemon  # noqa: E402


class TestFuzzDaemonExternalSync(unittest.TestCase):
    def test_external_seed_marker_records_injection_without_false_cov_reset(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            corpus = os.path.join(tmpdir, "corpus")
            artifacts = os.path.join(tmpdir, "artifacts")
            os.makedirs(corpus, exist_ok=True)
            os.makedirs(artifacts, exist_ok=True)

            sess = fuzz_daemon.FuzzSession(
                session_id="test_sync",
                binary="/bin/true",
                corpus_dir=corpus,
                engine="afl++",
                plateau_timeout=0.2,
                artifact_dir=artifacts,
            )
            sess.is_running = True
            sess._peak_coverage = 10
            orig_cov_time = time.time() - 5.0
            sess._last_new_cov_time = orig_cov_time
            sess._is_stagnated = True

            t = threading.Thread(target=sess._plateau_detector, daemon=True)
            t.start()
            try:
                # Simulate Go FuzzManager.InjectSeed writing directly to corpus + marker
                with open(os.path.join(corpus, "seed_external_1"), "wb") as f:
                    f.write(b"AAAA")
                with open(os.path.join(corpus, ".artex_seed_injected"), "w", encoding="utf-8") as mf:
                    mf.write("12345|auto_cmp_plateau\n")

                deadline = time.time() + 3.0
                while time.time() < deadline:
                    if sess._seeds_injected > 0:
                        break
                    time.sleep(0.05)

                self.assertGreaterEqual(sess._seeds_injected, 1)
                self.assertTrue(sess._is_stagnated, "external seed alone must not clear _is_stagnated until real coverage increases")
                self.assertAlmostEqual(sess._last_new_cov_time, orig_cov_time, places=3)

                sync_q = os.path.join(artifacts, "afl_findings", "artex_injected", "queue")
                self.assertTrue(os.path.isdir(sync_q))
                self.assertTrue(any("artex_ext_seed_external_1" in fn for fn in os.listdir(sync_q)))

                # Real coverage increase clears _is_stagnated and advances _last_new_cov_time
                sess._process_telemetry_line("bitmap_cvg        : 18.50%")
                self.assertFalse(sess._is_stagnated)
                self.assertGreater(sess._last_new_cov_time, orig_cov_time)
                self.assertEqual(sess._bitmap_cvg, 18.50)
            finally:
                sess.stop_requested = True
                t.join(timeout=2.0)

    def test_asan_buffering_cmp_tags_and_oneshot_summary_preserved(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            corpus = os.path.join(tmpdir, "corpus")
            artifacts = os.path.join(tmpdir, "artifacts")
            os.makedirs(corpus, exist_ok=True)
            os.makedirs(artifacts, exist_ok=True)
            cmp_log = os.path.join(artifacts, "cmp_trace.log")
            os.environ["ARTEX_CMP_LOG"] = cmp_log
            try:
                sess = fuzz_daemon.FuzzSession(
                    session_id="test_asan_buf",
                    binary="/bin/true",
                    corpus_dir=corpus,
                    engine="libfuzzer",
                    plateau_timeout=60,
                    artifact_dir=artifacts,
                )
                crash_file = os.path.join(artifacts, "crash-deadbeef")
                with open(crash_file, "wb") as cf:
                    cf.write(b"BOOM")

                # Multi-line ASan trace must wait for frames + Test unit written to before emitting
                lines = [
                    "==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014",
                    "WRITE of size 4 at 0x602000000014 thread T0",
                    "    #0 0x401122 in parse_hdr /src/parser.c:42:5",
                    "    #1 0x401200 in LLVMFuzzerTestOneInput /src/harness.c:12:3",
                    "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/parser.c:42:5 in parse_hdr",
                    f"artifact_prefix='{artifacts}/'; Test unit written to {crash_file}",
                ]
                for ln in lines[:-1]:
                    sess._check_crash_in_line(ln)
                self.assertEqual(len(sess._crashes), 0)
                sess._check_crash_in_line(lines[-1])
                self.assertEqual(len(sess._crashes), 1)
                self.assertIn("parse_hdr", sess._crashes[0].trace_excerpt)
                self.assertEqual(sess._crashes[0].crash_input_path, crash_file)

                # pop_pending_events must emit once without wiping get_summary()
                emitted = sess.pop_pending_events()
                self.assertEqual(len(emitted), 1)
                self.assertEqual(sess.pop_pending_events(), [])
                summary = sess.get_summary()
                self.assertEqual(len(summary["crashes"]), 1)

                # Both bracketed and bare CMP lines must be logged
                sess._process_telemetry_line("[CMP32] arg1=0x11223344 arg2=0x504b0304")
                sess._process_telemetry_line("CMP32 aabbccdd 12345678")
                with open(cmp_log, "r", encoding="utf-8") as clf:
                    cmp_txt = clf.read()
                self.assertIn("[CMP32] arg1=0x11223344 arg2=0x504b0304", cmp_txt)
                self.assertIn("CMP32 aabbccdd 12345678", cmp_txt)
            finally:
                os.environ.pop("ARTEX_CMP_LOG", None)

    def test_incremental_crash_watch_and_driller_seed_ingestion(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            corpus = os.path.join(tmpdir, "corpus")
            artifacts = os.path.join(tmpdir, "artifacts")
            driller_dir = os.path.join(artifacts, "auto_driller_seeds")
            os.makedirs(corpus, exist_ok=True)
            os.makedirs(driller_dir, exist_ok=True)

            sess = fuzz_daemon.FuzzSession(
                session_id="test_watch",
                binary="/bin/true",
                corpus_dir=corpus,
                engine="libfuzzer",
                artifact_dir=artifacts,
            )
            with open(os.path.join(artifacts, "crash-inc-01"), "wb") as cf:
                cf.write(b"CRASH")
            with open(os.path.join(driller_dir, "driller_seed_0_000.bin"), "wb") as df:
                df.write(b"SOLVED")

            sess._watch_incremental_crashes_and_concolic()
            self.assertEqual(len(sess._crashes), 1)
            self.assertTrue(os.path.isfile(os.path.join(corpus, "concolic_driller_seed_0_000.bin")))
            self.assertGreaterEqual(sess._seeds_injected, 1)

    def test_coverage_bitmap_emits_covered_pcs_and_frontier_blocks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = coverage_bitmap_engine.CoverageBitmap()
            bm.record_pc(0x401100)
            bm.record_pc(0x401120)
            bm.record_frontier_block(0x401140)
            bm.record_frontier_block(0x401100)  # already covered, must be excluded from frontier_blocks
            d = bm.to_dict()
            self.assertEqual(d["covered_pcs"], ["0x401100", "0x401120"])
            self.assertEqual(d["frontier_blocks"], ["0x401140"])
            self.assertEqual(d["covered_pcs_count"], 2)
            self.assertEqual(d["frontier_blocks_count"], 1)

            # Verify _populate_frontier_blocks extracts uncovered conditional branch targets from objdump
            fake_objdump = (
                "0000000000401000 <vuln_fn>:\n"
                "  401000: 55                    push   %rbp\n"
                "  401004: 74 10                 je     401016 <vuln_fn+0x16>\n"
                "  401006: c3                    ret\n"
                "  401016: 90                    nop\n"
            )
            bin_p = os.path.join(tmpdir, "bin")
            with open(bin_p, "wb") as bf:
                bf.write(b"\x7fELF")
            ext = coverage_bitmap_engine.CoverageExtractor(bin_p)
            with mock.patch.object(coverage_bitmap_engine.shutil, "which", return_value="/usr/bin/objdump"), \
                 mock.patch.object(coverage_bitmap_engine.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=fake_objdump)):
                bm2 = coverage_bitmap_engine.CoverageBitmap()
                bm2.record_pc(0x401000)
                ext._populate_frontier_blocks(bm2)
                d2 = bm2.to_dict()
                self.assertIn("0x401000", d2["covered_pcs"])
                self.assertIn("0x401016", d2["frontier_blocks"])

    def test_zero_peak_plateau_recurring_directed_concolic_and_jazzer_flags(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            corpus = os.path.join(tmpdir, "corpus")
            artifacts = os.path.join(tmpdir, "artifacts")
            os.makedirs(corpus, exist_ok=True)
            os.makedirs(artifacts, exist_ok=True)

            # 1. Jazzer command flags
            java_harness = os.path.join(tmpdir, "PacketFuzz.java")
            with open(java_harness, "w", encoding="utf-8") as f:
                f.write("package com.example;\npublic class PacketFuzz {}\n")
            jz_sess = fuzz_daemon.FuzzSession(
                session_id="test_jazzer",
                binary=java_harness,
                corpus_dir=corpus,
                engine="jazzer",
                max_time=10,
                artifact_dir=artifacts,
            )
            with mock.patch.object(fuzz_daemon.shutil, "which", return_value="/usr/local/bin/jazzer"):
                cmd = jz_sess._build_command()
            self.assertTrue(any(a.startswith("--cp=") for a in cmd), cmd)
            self.assertIn("--target_class=com.example.PacketFuzz", cmd)
            self.assertIn("--custom_hooks=fuzz.sanitizers.ArtexSecurityHooks", cmd)

            # 2. Plateau triggers even when _peak_coverage == 0 and launches recurring directed concolic with --target-sinks & --coverage-bitmap
            bin_p = os.path.join(tmpdir, "fuzz_target_bin")
            with open(bin_p, "wb") as bf:
                bf.write(b"\x7fELF")
            with open(os.path.join(corpus, "seed0"), "wb") as sf:
                sf.write(b"INIT")
            ts_path = os.path.join(artifacts, "target_sinks.json")
            with open(ts_path, "w", encoding="utf-8") as tf:
                json.dump({"sink_rvas": ["0x401200"], "target_sinks": [{"rva_hex": "0x401200"}]}, tf)

            sess = fuzz_daemon.FuzzSession(
                session_id="test_zero_peak",
                binary=bin_p,
                corpus_dir=corpus,
                engine="libfuzzer",
                plateau_timeout=0.15,
                artifact_dir=artifacts,
            )
            sess.is_running = True
            sess.started_at = time.time() - 1.0
            sess._last_new_cov_time = sess.started_at
            sess._peak_coverage = 0

            concolic_calls = []

            def fake_subproc_run(cmd_args, **kwargs):
                if any("concolic_engine.py" in str(a) for a in cmd_args):
                    concolic_calls.append(list(cmd_args))
                return mock.Mock(returncode=0, stdout="", stderr="")

            old_env = os.environ.pop("ARTEX_AUTO_CONCOLIC", None)
            try:
                with mock.patch.object(fuzz_daemon.subprocess, "run", side_effect=fake_subproc_run):
                    t = threading.Thread(target=sess._plateau_detector, daemon=True)
                    t.start()
                    try:
                        deadline = time.time() + 4.0
                        while time.time() < deadline and not concolic_calls:
                            time.sleep(0.05)
                        self.assertTrue(sess._is_stagnated)
                        self.assertGreaterEqual(len(sess._stagnation_events), 1)
                        self.assertGreaterEqual(len(concolic_calls), 1)
                        first_cmd = concolic_calls[0]
                        self.assertIn("--target-sinks", first_cmd)
                        self.assertIn("--coverage-bitmap", first_cmd)

                        # Verify recurring capability (not 1-shot)
                        with sess._lock:
                            sess._last_concolic_ts = time.time() - 10.0
                        sess._trigger_auto_concolic_on_stagnation()
                        deadline2 = time.time() + 2.0
                        while time.time() < deadline2 and len(concolic_calls) < 2:
                            time.sleep(0.05)
                        self.assertGreaterEqual(len(concolic_calls), 2)
                    finally:
                        sess.stop_requested = True
                        t.join(timeout=2.0)
            finally:
                if old_env is not None:
                    os.environ["ARTEX_AUTO_CONCOLIC"] = old_env

    def test_protocol_daemon_captures_tokens_delimiters_and_mutates_across_dfa(self):
        tokens, delims = protocol_daemon.extract_response_tokens_and_delimiters(
            b"CHALLENGE SESSION=tok_99a1b2;NONCE=7744\r\n"
        )
        self.assertIn(b"\r\n", delims)
        self.assertIn(b";", delims)
        self.assertIn(b"=", delims)
        self.assertIn(b"tok_99a1b2", tokens)

        dfa = protocol_daemon.ProtocolDFA("raw")
        dfa.observe_response(b"NOAUTH SESSION=srv_tok_42|READY\r\n")
        self.assertEqual(dfa.state, "CHALLENGE")
        self.assertEqual(dfa.last_challenge_token, b"srv_tok_42")
        stages = dfa.build_stage_sequence(b"PING", b"PONG", 0)
        self.assertTrue(any(b"srv_tok_42" in st for st in stages))

        # Real loopback TCP server verifying token capture & DFA state progression
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        port = srv.getsockname()[1]
        observed_inputs = []
        stop_flag = threading.Event()

        def _srv_loop():
            srv.settimeout(0.2)
            while not stop_flag.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(0.5)
                    try:
                        d1 = conn.recv(1024)
                        observed_inputs.append(d1)
                        conn.sendall(b"NOAUTH SESSION=dyn_nonce_881;MODE=1\r\n")
                        d2 = conn.recv(1024)
                        observed_inputs.append(d2)
                        conn.sendall(b"OK AUTHENTICATED|CMD\r\n")
                        d3 = conn.recv(1024)
                        observed_inputs.append(d3)
                        conn.sendall(b"OK DONE\r\n")
                    except Exception:
                        pass

        srv_t = threading.Thread(target=_srv_loop, daemon=True)
        srv_t.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir, mock.patch.dict(os.environ, {"ARTEX_ALLOW_INTERNAL_TARGETS": "1"}):
                res = protocol_daemon.run_fuzz_session(
                    "127.0.0.1", port, "tcp", "raw", iterations=4, timeout=1.0, out_dir=tmpdir
                )
                self.assertEqual(res["status"], "success")
                self.assertGreater(res["captured_tokens_count"], 0)
                self.assertIn("CHALLENGE", res["dfa_states_visited"])
                self.assertIn("AUTHENTICATED", res["dfa_states_visited"])
                self.assertTrue(any(b"dyn_nonce_881" in inp for inp in observed_inputs))
        finally:
            stop_flag.set()
            srv.close()
            srv_t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
