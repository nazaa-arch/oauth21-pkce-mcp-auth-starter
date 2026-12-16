import base64
import hashlib
import unittest

from mcp_oauth21.pkce import (
    derive_code_challenge,
    generate_code_verifier,
    generate_pkce_pair,
    verify_pkce_challenge,
)


class TestPKCE(unittest.TestCase):
    def test_generate_pkce_pair_s256(self) -> None:
        pair = generate_pkce_pair(length=64)
        self.assertEqual(pair.code_challenge_method, "S256")
        self.assertEqual(len(pair.code_verifier), 64)
        expected_digest = hashlib.sha256(pair.code_verifier.encode("ascii")).digest()
        expected_challenge = base64.urlsafe_b64encode(expected_digest).rstrip(b"=").decode("ascii")
        self.assertEqual(pair.code_challenge, expected_challenge)
        self.assertTrue(verify_pkce_challenge(pair.code_verifier, pair.code_challenge, "S256"))

    def test_rejects_plain_method(self) -> None:
        verifier = generate_code_verifier(43)
        with self.assertRaises(ValueError):
            derive_code_challenge(verifier, method="plain")
        self.assertFalse(verify_pkce_challenge(verifier, verifier, method="plain"))

    def test_rejects_invalid_verifier_lengths_and_characters(self) -> None:
        with self.assertRaises(ValueError):
            generate_code_verifier(42)
        with self.assertRaises(ValueError):
            generate_code_verifier(129)
        with self.assertRaises(ValueError):
            derive_code_challenge("short")
        with self.assertRaises(ValueError):
            derive_code_challenge("a" * 42 + "!")

    def test_mismatch_verifier_fails_verification(self) -> None:
        pair = generate_pkce_pair()
        other = generate_code_verifier()
        self.assertFalse(verify_pkce_challenge(other, pair.code_challenge, "S256"))
        self.assertFalse(verify_pkce_challenge(pair.code_verifier, "invalid-challenge", "S256"))


if __name__ == "__main__":
    unittest.main()
