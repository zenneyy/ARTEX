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


if __name__ == "__main__":
    unittest.main()
