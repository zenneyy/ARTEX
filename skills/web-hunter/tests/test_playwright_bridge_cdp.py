import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import playwright_session_bridge as bridge  # noqa: E402


class PlaywrightBridgeCDPTests(unittest.TestCase):
    def test_launch_args_include_loopback_cdp_port_when_configured(self):
        args_none = bridge._launch_args(cdp_port=0)
        self.assertFalse(any(a.startswith("--remote-debugging-port=") for a in args_none))

        args_cdp = bridge._launch_args(cdp_port=9333)
        self.assertIn("--remote-debugging-port=9333", args_cdp)
        self.assertIn("--remote-debugging-address=127.0.0.1", args_cdp)

    def test_hydrate_persistent_storage_state_sets_cookies_and_init_script(self):
        class FakeContext:
            def __init__(self):
                self.cookies = []
                self.scripts = []

            def add_cookies(self, items):
                self.cookies.extend(items)

            def add_init_script(self, src):
                self.scripts.append(src)

        with tempfile.TemporaryDirectory() as tmp:
            st_path = os.path.join(tmp, "state.json")
            with open(st_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "cookies": [{"name": "sid", "value": "abc", "domain": "app.example.com", "path": "/"}],
                        "origins": [
                            {
                                "origin": "https://app.example.com",
                                "localStorage": [{"name": "token", "value": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"}],
                            }
                        ],
                    },
                    fh,
                )
            ctx = FakeContext()
            bridge._hydrate_persistent_storage_state(ctx, st_path)
            self.assertEqual(len(ctx.cookies), 1)
            self.assertEqual(ctx.cookies[0]["name"], "sid")
            self.assertEqual(len(ctx.scripts), 1)
            self.assertIn("https://app.example.com", ctx.scripts[0])

    def test_validate_nav_url_blocks_ssrf_and_enforces_program_profile(self):
        with self.assertRaises(ValueError):
            bridge._validate_nav_url("http://169.254.169.254/latest/meta-data/", allow_internal=False, has_proxy=True)
        with self.assertRaises(ValueError):
            bridge._validate_nav_url("file:///etc/passwd", allow_internal=True, has_proxy=True)

        prev_allowed = os.environ.get("ARTEX_PROGRAM_ALLOWED_HOSTS")
        try:
            os.environ["ARTEX_PROGRAM_ALLOWED_HOSTS"] = "app.allowed.test"
            self.assertEqual(
                bridge._validate_nav_url("https://app.allowed.test/login", allow_internal=False, has_proxy=True),
                "https://app.allowed.test/login",
            )
            with self.assertRaises(Exception):
                bridge._validate_nav_url("https://evil.other.test/", allow_internal=False, has_proxy=True)
        finally:
            if prev_allowed is None:
                os.environ.pop("ARTEX_PROGRAM_ALLOWED_HOSTS", None)
            else:
                os.environ["ARTEX_PROGRAM_ALLOWED_HOSTS"] = prev_allowed


if __name__ == "__main__":
    unittest.main()
