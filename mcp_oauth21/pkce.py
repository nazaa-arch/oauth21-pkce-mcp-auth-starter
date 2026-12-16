"""RFC 7636 / OAuth 2.1 PKCE (S256-only) utilities.

OAuth 2.1 mandates PKCE for all authorization code flows and deprecates the
``plain`` method in favor of ``S256`` (SHA-256 + unpadded base64url).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

MIN_VERIFIER_LENGTH = 43
MAX_VERIFIER_LENGTH = 128
# RFC 7636 Section 4.1 unreserved characters: ALPHA / DIGIT / "-" / "." / "_" / "~"
_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43}$")


@dataclass(frozen=True, slots=True)
class PKCEPair:
    """Pair of PKCE code verifier and derived S256 code challenge."""

    code_verifier: str
    code_challenge: str
    code_challenge_method: str = "S256"


def validate_code_verifier(verifier: str) -> None:
    """Validate that a PKCE code verifier conforms to RFC 7636 constraints."""
    if not isinstance(verifier, str) or not _VERIFIER_RE.fullmatch(verifier):
        raise ValueError(
            "code_verifier must be 43-128 characters from [A-Za-z0-9-._~]"
        )


def generate_code_verifier(length: int = 64) -> str:
    """Generate a cryptographically random PKCE code verifier."""
    if not (MIN_VERIFIER_LENGTH <= length <= MAX_VERIFIER_LENGTH):
        raise ValueError(
            f"length must be between {MIN_VERIFIER_LENGTH} and {MAX_VERIFIER_LENGTH}"
        )
    # token_urlsafe outputs [A-Za-z0-9-_], which is a strict subset of RFC 7636 unreserved chars.
    raw = secrets.token_urlsafe(length)
    verifier = raw[:length]
    validate_code_verifier(verifier)
    return verifier


def derive_code_challenge(verifier: str, method: str = "S256") -> str:
    """Derive an S256 PKCE code challenge from a code verifier."""
    if method != "S256":
        raise ValueError("OAuth 2.1 requires code_challenge_method='S256'")
    validate_code_verifier(verifier)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_pkce_pair(length: int = 64) -> PKCEPair:
    """Generate a fresh PKCE code verifier and S256 challenge pair."""
    verifier = generate_code_verifier(length=length)
    challenge = derive_code_challenge(verifier, method="S256")
    return PKCEPair(
        code_verifier=verifier,
        code_challenge=challenge,
        code_challenge_method="S256",
    )


def verify_pkce_challenge(
    verifier: str,
    challenge: str,
    method: str = "S256",
) -> bool:
    """Verify a PKCE verifier against a stored challenge using constant-time comparison."""
    if method != "S256":
        return False
    if not isinstance(challenge, str) or not _CHALLENGE_RE.fullmatch(challenge):
        return False
    try:
        expected = derive_code_challenge(verifier, method="S256")
    except ValueError:
        return False
    return hmac.compare_digest(expected, challenge)
