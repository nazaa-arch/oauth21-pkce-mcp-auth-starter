"""Stdlib-only HS256 JWT signing and verification with RFC 8707 audience binding."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any


class TokenValidationError(ValueError):
    """Raised when a JWT fails signature, format, or claim validation."""


@dataclass(frozen=True, slots=True)
class TokenClaims:
    """Normalized claims extracted from a verified OAuth 2.1 access token."""

    iss: str
    sub: str
    aud: str | list[str]
    client_id: str
    scope: str
    exp: int
    iat: int
    jti: str
    raw: dict[str, Any]

    @property
    def scopes(self) -> tuple[str, ...]:
        """Return scopes as a normalized tuple."""
        return tuple(s for s in self.scope.split(" ") if s)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment.encode("ascii") + padding.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise TokenValidationError("Malformed base64url segment") from exc


def sign_jwt(
    claims: dict[str, Any],
    secret: bytes,
    *,
    headers: dict[str, Any] | None = None,
) -> str:
    """Sign claims as an HS256 JSON Web Token using Python's standard library."""
    if not secret:
        raise ValueError("Signing secret must not be empty")
    jwt_header = {"alg": "HS256", "typ": "at+jwt"}
    if headers:
        jwt_header.update(headers)
    encoded_header = _b64url_encode(
        json.dumps(jwt_header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    encoded_payload = _b64url_encode(
        json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{encoded_header}.{encoded_payload}.{_b64url_encode(signature)}"


def decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decode JWT header and payload without verifying signature (for inspection only)."""
    parts = token.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise TokenValidationError("JWT must contain three non-empty segments")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except TokenValidationError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise TokenValidationError("JWT header or payload is not valid JSON") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenValidationError("JWT header and payload must be JSON objects")
    return header, payload


def verify_jwt(
    token: str,
    secret: bytes,
    *,
    expected_issuer: str | None = None,
    expected_audience: str | None = None,
    now: int | None = None,
    clock_skew_seconds: int = 30,
    check_exp: bool = True,
) -> TokenClaims:
    """Verify an HS256 JWT signature, lifetime claims, issuer, and RFC 8707 audience."""
    parts = token.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise TokenValidationError("JWT must contain three non-empty segments")

    header, payload = decode_jwt_unverified(token)
    if header.get("alg") != "HS256":
        raise TokenValidationError("Unsupported JWT algorithm; expected HS256")

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    actual_sig = _b64url_decode(parts[2])
    if not hmac.compare_digest(actual_sig, expected_sig):
        raise TokenValidationError("Invalid JWT signature")

    current_time = int(time.time()) if now is None else now

    exp = payload.get("exp")
    if not isinstance(exp, int):
        raise TokenValidationError("Token missing integer 'exp' claim")
    if check_exp and current_time - clock_skew_seconds >= exp:
        raise TokenValidationError("Token has expired")

    nbf = payload.get("nbf")
    if nbf is not None:
        if not isinstance(nbf, int):
            raise TokenValidationError("Token 'nbf' claim must be an integer")
        if check_exp and current_time + clock_skew_seconds < nbf:
            raise TokenValidationError("Token is not yet valid")

    if expected_issuer is not None and payload.get("iss") != expected_issuer:
        raise TokenValidationError("Token issuer mismatch")

    aud = payload.get("aud")
    if expected_audience is not None:
        if isinstance(aud, str):
            aud_ok = aud == expected_audience
        elif isinstance(aud, list):
            aud_ok = expected_audience in aud
        else:
            aud_ok = False
        if not aud_ok:
            raise TokenValidationError(
                f"Token audience {aud!r} does not match expected resource {expected_audience!r}"
            )

    return TokenClaims(
        iss=str(payload.get("iss", "")),
        sub=str(payload.get("sub", "")),
        aud=aud if isinstance(aud, (str, list)) else "",
        client_id=str(payload.get("client_id", "")),
        scope=str(payload.get("scope", "")),
        exp=exp,
        iat=int(payload.get("iat", 0)),
        jti=str(payload.get("jti", "")),
        raw=payload,
    )
