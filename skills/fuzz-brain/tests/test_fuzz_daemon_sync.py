import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import fuzz_daemon  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
