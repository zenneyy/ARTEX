import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))
import playwright_form_login as m


class TestPlaywrightFormLogin(unittest.TestCase):
    def test_ssrf_blocks_private_and_loopback(self):
        self.assertTrue(m._is_blocked_ip("127.0.0.1"))
        self.assertTrue(m._is_blocked_ip("169.254.169.254"))
        self.assertTrue(m._is_blocked_ip("10.0.0.1"))
        self.assertTrue(m._is_blocked_ip("localhost"))

    def test_selectors_prioritize_explicit_fields_with_generic_fallbacks(self):
        u_sels = m._build_user_selectors("auth_uid")
        self.assertEqual(u_sels[0], 'input[name="auth_uid"]')
        self.assertIn('input[autocomplete="username"]', u_sels)
        p_sels = m._build_pass_selectors("auth_pwd")
        self.assertEqual(p_sels[0], 'input[name="auth_pwd"]')
        self.assertIn('input[type="password"]', p_sels)

    def test_url_normalization(self):
        self.assertNotEqual(
            m._normalize_url_key("https://mein.wien.gv.at/login?redirect=1"),
            m._normalize_url_key("https://mein.wien.gv.at/"),
        )

    def test_generate_totp_rfc6238_and_selectors(self):
        # RFC 6238 Appendix B SHA1 test vector for secret "12345678901234567890" (base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
        secret_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(m.generate_totp(secret_b32, at_time=59, digits=8), "94287082")
        self.assertEqual(m.generate_totp(secret_b32, at_time=59, digits=6), "287082")
        sels = m._build_totp_selectors("mfa_pin")
        self.assertEqual(sels[0], 'input[name="mfa_pin"]')
        self.assertIn('input[autocomplete="one-time-code"]', sels)


if __name__ == "__main__":
    unittest.main()
