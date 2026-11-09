import unittest

from app.totp import extract_seed, get_code


class TotpTests(unittest.TestCase):
    def test_sha256_vector(self):
        # RFC 6238 SHA-256 secret, base32 encoded; app intentionally uses 6 digits.
        seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
        self.assertEqual(get_code(seed, 59), "119246")

    def test_extracts_seed_from_url(self):
        self.assertEqual(
            extract_seed("otpauth://totp/Riot?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256"),
            "JBSWY3DPEHPK3PXP",
        )

    def test_rejects_invalid_seed(self):
        with self.assertRaises(ValueError):
            extract_seed("not valid!")


if __name__ == "__main__":
    unittest.main()
