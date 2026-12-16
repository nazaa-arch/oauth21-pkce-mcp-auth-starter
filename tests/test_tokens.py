import unittest

from mcp_oauth21.tokens import (
    TokenValidationError,
    decode_jwt_unverified,
    sign_jwt,
    verify_jwt,
)


class TestTokens(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = b"super-secret-signing-key-32bytes"
        self.now = 1_760_000_000

    def test_sign_and_verify_jwt_with_audience(self) -> None:
        token = sign_jwt(
            {
                "iss": "https://auth.example.com",
                "sub": "user-123",
                "aud": "https://mcp.example.com/mcp",
                "client_id": "mcp_client_1",
                "scope": "mcp:tools:read mcp:tools:execute",
                "iat": self.now,
                "nbf": self.now,
                "exp": self.now + 600,
                "jti": "jti-1",
            },
            self.secret,
        )
        header, payload = decode_jwt_unverified(token)
        self.assertEqual(header["alg"], "HS256")
        self.assertEqual(payload["sub"], "user-123")

        claims = verify_jwt(
            token,
            self.secret,
            expected_issuer="https://auth.example.com",
            expected_audience="https://mcp.example.com/mcp",
            now=self.now + 10,
        )
        self.assertEqual(claims.scopes, ("mcp:tools:read", "mcp:tools:execute"))
        self.assertEqual(claims.client_id, "mcp_client_1")

    def test_wrong_secret_rejected(self) -> None:
        token = sign_jwt(
            {
                "iss": "https://auth.example.com",
                "sub": "user-123",
                "aud": "https://mcp.example.com/mcp",
                "exp": self.now + 600,
            },
            self.secret,
        )
        with self.assertRaises(TokenValidationError):
            verify_jwt(token, b"wrong-secret", now=self.now)

    def test_expired_and_nbf_tokens_rejected(self) -> None:
        token = sign_jwt(
            {
                "iss": "https://auth.example.com",
                "sub": "user-123",
                "aud": "https://mcp.example.com/mcp",
                "nbf": self.now + 100,
                "exp": self.now + 200,
            },
            self.secret,
        )
        with self.assertRaises(TokenValidationError):
            verify_jwt(token, self.secret, now=self.now)
        with self.assertRaises(TokenValidationError):
            verify_jwt(token, self.secret, now=self.now + 250)

    def test_audience_and_issuer_mismatch_rejected(self) -> None:
        token = sign_jwt(
            {
                "iss": "https://auth.example.com",
                "sub": "user-123",
                "aud": "https://mcp-a.example.com/mcp",
                "exp": self.now + 600,
            },
            self.secret,
        )
        with self.assertRaises(TokenValidationError):
            verify_jwt(
                token,
                self.secret,
                expected_issuer="https://auth.example.com",
                expected_audience="https://mcp-b.example.com/mcp",
                now=self.now,
            )
        with self.assertRaises(TokenValidationError):
            verify_jwt(
                token,
                self.secret,
                expected_issuer="https://other-issuer.example.com",
                now=self.now,
            )


if __name__ == "__main__":
    unittest.main()
