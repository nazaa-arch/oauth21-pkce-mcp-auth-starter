"""In-memory OAuth 2.1 Authorization Server with PKCE, DCR (RFC 7591),
Resource Indicators (RFC 8707), and Refresh Token Rotation.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urlparse

from .pkce import verify_pkce_challenge
from .tokens import TokenValidationError, sign_jwt, verify_jwt


class OAuthError(Exception):
    """Structured OAuth 2.1 error with standard error code and HTTP status."""

    def __init__(
        self,
        error: str,
        description: str,
        status_code: int = 400,
    ) -> None:
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status_code = status_code

    def to_dict(self) -> dict[str, str]:
        return {"error": self.error, "error_description": self.description}


@dataclass(slots=True)
class ClientRegistration:
    """Registered OAuth 2.1 client (public PKCE client or confidential client)."""

    client_id: str
    client_name: str
    redirect_uris: tuple[str, ...]
    grant_types: tuple[str, ...] = ("authorization_code", "refresh_token")
    response_types: tuple[str, ...] = ("code",)
    token_endpoint_auth_method: str = "none"
    scope: str = "mcp:tools:read mcp:tools:execute a2a:tasks:read a2a:tasks:write"
    client_secret_hash: str | None = None
    created_at: int = field(default_factory=lambda: int(time.time()))


@dataclass(slots=True)
class AuthorizationCodeRecord:
    """Single-use OAuth 2.1 authorization code bound to PKCE + RFC 8707 resource."""

    code: str
    client_id: str
    redirect_uri: str
    subject: str
    scope: str
    resource: str
    code_challenge: str
    code_challenge_method: str
    expires_at: int
    used: bool = False


@dataclass(slots=True)
class RefreshTokenRecord:
    """Rotating refresh token linked to a token family for replay detection."""

    token_hash: str
    family_id: str
    client_id: str
    subject: str
    scope: str
    resource: str
    expires_at: int
    revoked: bool = False
    rotated: bool = False


@dataclass(frozen=True, slots=True)
class TokenResponse:
    """OAuth 2.1 token endpoint JSON payload."""

    access_token: str
    token_type: str
    expires_in: int
    scope: str
    refresh_token: str | None = None
    resource: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "scope": self.scope,
        }
        if self.refresh_token is not None:
            payload["refresh_token"] = self.refresh_token
        if self.resource is not None:
            payload["resource"] = self.resource
        return payload


def _hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _validate_redirect_uri(uri: str) -> str:
    parsed = urlparse(uri)
    if parsed.fragment:
        raise OAuthError(
            "invalid_redirect_uri",
            "Redirect URI must not contain a fragment component",
        )
    if parsed.scheme == "https" and parsed.netloc:
        return uri
    if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}:
        return uri
    raise OAuthError(
        "invalid_redirect_uri",
        "Redirect URI must use https or a loopback http://localhost|127.0.0.1 address",
    )


def _validate_resource_uri(resource: str) -> str:
    parsed = urlparse(resource)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc or parsed.fragment:
        raise OAuthError(
            "invalid_target",
            "RFC 8707 resource indicator must be an absolute HTTP(S) URI without fragments",
        )
    return resource.rstrip("/")


class OAuth21AuthorizationServer:
    """OAuth 2.1 Authorization Server tailored for unified MCP & A2A authorization."""

    def __init__(
        self,
        issuer: str,
        signing_secret: bytes | None = None,
        *,
        access_token_ttl: int = 900,
        refresh_token_ttl: int = 86400,
        auth_code_ttl: int = 120,
        allowed_resources: set[str] | None = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self._signing_secret = signing_secret or secrets.token_bytes(32)
        self.access_token_ttl = access_token_ttl
        self.refresh_token_ttl = refresh_token_ttl
        self.auth_code_ttl = auth_code_ttl
        self.allowed_resources = (
            {r.rstrip("/") for r in allowed_resources} if allowed_resources else None
        )
        self._clients: dict[str, ClientRegistration] = {}
        self._codes: dict[str, AuthorizationCodeRecord] = {}
        self._refresh_tokens: dict[str, RefreshTokenRecord] = {}
        self._revoked_jtis: set[str] = set()

    @property
    def signing_secret(self) -> bytes:
        """Return signing secret bytes (for local resource servers sharing HS256)."""
        return self._signing_secret

    def register_client(
        self,
        client_name: str,
        redirect_uris: list[str],
        *,
        scope: str = "mcp:tools:read mcp:tools:execute a2a:tasks:read a2a:tasks:write",
        token_endpoint_auth_method: str = "none",
    ) -> tuple[ClientRegistration, str | None]:
        """RFC 7591 Dynamic Client Registration for MCP/A2A clients."""
        if not client_name.strip():
            raise OAuthError("invalid_client_metadata", "client_name must not be empty")
        if not redirect_uris:
            raise OAuthError(
                "invalid_redirect_uri", "At least one redirect_uri is required"
            )
        validated_uris = tuple(_validate_redirect_uri(u) for u in redirect_uris)
        if token_endpoint_auth_method not in {"none", "client_secret_post"}:
            raise OAuthError(
                "invalid_client_metadata",
                "Unsupported token_endpoint_auth_method",
            )

        client_id = f"mcp_{secrets.token_urlsafe(16)}"
        plain_secret: str | None = None
        secret_hash: str | None = None
        if token_endpoint_auth_method == "client_secret_post":
            plain_secret = f"sec_{secrets.token_urlsafe(24)}"
            secret_hash = _hash_secret(plain_secret)

        reg = ClientRegistration(
            client_id=client_id,
            client_name=client_name.strip(),
            redirect_uris=validated_uris,
            token_endpoint_auth_method=token_endpoint_auth_method,
            scope=scope,
            client_secret_hash=secret_hash,
        )
        self._clients[client_id] = reg
        return reg, plain_secret

    def get_client(self, client_id: str) -> ClientRegistration:
        client = self._clients.get(client_id)
        if client is None:
            raise OAuthError("invalid_client", "Unknown client_id", status_code=401)
        return client

    def build_authorization_url(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        resource: str,
        scope: str,
        state: str,
        code_challenge_method: str = "S256",
    ) -> str:
        """Construct an OAuth 2.1 + PKCE + RFC 8707 authorization URL."""
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "resource": resource.rstrip("/"),
        }
        return f"{self.issuer}/authorize?{urlencode(params)}"

    def authorize(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        response_type: str,
        code_challenge: str,
        code_challenge_method: str,
        resource: str,
        subject: str,
        scope: str | None = None,
        state: str | None = None,
        now: int | None = None,
    ) -> tuple[str, str]:
        """Validate an authorization request and issue a single-use code + redirect URL."""
        client = self.get_client(client_id)
        if redirect_uri not in client.redirect_uris:
            raise OAuthError(
                "invalid_request",
                "redirect_uri does not exactly match registered client redirect_uris",
            )
        if response_type != "code":
            raise OAuthError(
                "unsupported_response_type",
                "OAuth 2.1 only permits response_type='code'",
            )
        if code_challenge_method != "S256" or not code_challenge:
            raise OAuthError(
                "invalid_request",
                "OAuth 2.1 mandates PKCE with code_challenge_method='S256'",
            )
        canonical_resource = _validate_resource_uri(resource)
        if (
            self.allowed_resources is not None
            and canonical_resource not in self.allowed_resources
        ):
            raise OAuthError(
                "invalid_target",
                f"Resource {canonical_resource!r} is not permitted by this server",
            )

        granted_scope = self._resolve_scopes(client.scope, scope)
        current_time = int(time.time()) if now is None else now
        code = f"ac_{secrets.token_urlsafe(24)}"
        self._codes[code] = AuthorizationCodeRecord(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            subject=subject,
            scope=granted_scope,
            resource=canonical_resource,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            expires_at=current_time + self.auth_code_ttl,
        )

        query: dict[str, str] = {"code": code}
        if state is not None:
            query["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return code, f"{redirect_uri}{sep}{urlencode(query)}"

    def exchange_code(
        self,
        *,
        grant_type: str,
        code: str,
        redirect_uri: str,
        client_id: str,
        code_verifier: str,
        resource: str | None = None,
        client_secret: str | None = None,
        now: int | None = None,
    ) -> TokenResponse:
        """Exchange an authorization code + PKCE verifier for audience-bound tokens."""
        if grant_type != "authorization_code":
            raise OAuthError("unsupported_grant_type", "Expected authorization_code")

        client = self._authenticate_client(client_id, client_secret)
        record = self._codes.get(code)
        if record is None or record.client_id != client.client_id:
            raise OAuthError("invalid_grant", "Authorization code is invalid")

        current_time = int(time.time()) if now is None else now
        if record.used:
            # RFC 6749 / OAuth 2.1: code replay invalidates code and signals breach.
            raise OAuthError("invalid_grant", "Authorization code has already been used")
        record.used = True

        if current_time >= record.expires_at:
            raise OAuthError("invalid_grant", "Authorization code has expired")
        if record.redirect_uri != redirect_uri:
            raise OAuthError("invalid_grant", "redirect_uri mismatch")
        if resource is not None and _validate_resource_uri(resource) != record.resource:
            raise OAuthError(
                "invalid_target",
                "Requested resource does not match authorized RFC 8707 resource",
            )
        if not verify_pkce_challenge(
            code_verifier, record.code_challenge, record.code_challenge_method
        ):
            raise OAuthError("invalid_grant", "PKCE code_verifier verification failed")

        return self._issue_token_pair(
            client_id=client.client_id,
            subject=record.subject,
            scope=record.scope,
            resource=record.resource,
            now=current_time,
        )

    def refresh_access_token(
        self,
        *,
        grant_type: str,
        refresh_token: str,
        client_id: str,
        scope: str | None = None,
        resource: str | None = None,
        client_secret: str | None = None,
        now: int | None = None,
    ) -> TokenResponse:
        """Rotate a refresh token and issue a fresh audience-bound access token."""
        if grant_type != "refresh_token":
            raise OAuthError("unsupported_grant_type", "Expected refresh_token")

        client = self._authenticate_client(client_id, client_secret)
        token_hash = _hash_secret(refresh_token)
        record = self._refresh_tokens.get(token_hash)
        if record is None or record.client_id != client.client_id:
            raise OAuthError("invalid_grant", "Refresh token is invalid")

        if record.rotated or record.revoked:
            # OAuth 2.1 Section 4.3.1: detect refresh token replay & revoke whole family.
            self._revoke_family(record.family_id)
            raise OAuthError(
                "invalid_grant",
                "Refresh token reuse detected; token family revoked",
            )

        current_time = int(time.time()) if now is None else now
        if current_time >= record.expires_at:
            raise OAuthError("invalid_grant", "Refresh token has expired")

        if resource is not None and _validate_resource_uri(resource) != record.resource:
            raise OAuthError(
                "invalid_target",
                "Refresh cannot widen or switch bound RFC 8707 resource",
            )

        effective_scope = self._resolve_scopes(record.scope, scope)
        record.rotated = True
        return self._issue_token_pair(
            client_id=client.client_id,
            subject=record.subject,
            scope=effective_scope,
            resource=record.resource,
            family_id=record.family_id,
            now=current_time,
        )

    def revoke_token(self, token: str) -> None:
        """RFC 7009 token revocation for refresh tokens or JWT access tokens."""
        token_hash = _hash_secret(token)
        rt = self._refresh_tokens.get(token_hash)
        if rt is not None:
            self._revoke_family(rt.family_id)
            return
        try:
            claims = verify_jwt(
                token,
                self._signing_secret,
                expected_issuer=self.issuer,
                check_exp=False,
            )
            if claims.jti:
                self._revoked_jtis.add(claims.jti)
        except TokenValidationError:
            # RFC 7009 Section 2.2: invalid tokens return 200 OK without error.
            return

    def introspect_token(
        self, token: str, *, now: int | None = None
    ) -> dict[str, Any]:
        """RFC 7662 token introspection."""
        try:
            claims = verify_jwt(
                token,
                self._signing_secret,
                expected_issuer=self.issuer,
                now=now,
            )
        except TokenValidationError:
            return {"active": False}
        if claims.jti in self._revoked_jtis:
            return {"active": False}
        return {
            "active": True,
            "iss": claims.iss,
            "sub": claims.sub,
            "aud": claims.aud,
            "client_id": claims.client_id,
            "scope": claims.scope,
            "exp": claims.exp,
            "iat": claims.iat,
            "jti": claims.jti,
            "token_type": "Bearer",
        }

    def is_jti_revoked(self, jti: str) -> bool:
        return jti in self._revoked_jtis

    def _authenticate_client(
        self, client_id: str, client_secret: str | None
    ) -> ClientRegistration:
        client = self.get_client(client_id)
        if client.token_endpoint_auth_method == "client_secret_post":
            if not client_secret or not client.client_secret_hash:
                raise OAuthError(
                    "invalid_client", "Client secret is required", status_code=401
                )
            if not hmac.compare_digest(
                _hash_secret(client_secret), client.client_secret_hash
            ):
                raise OAuthError(
                    "invalid_client", "Invalid client credentials", status_code=401
                )
        return client

    def _resolve_scopes(self, allowed_scope: str, requested_scope: str | None) -> str:
        allowed = [s for s in allowed_scope.split(" ") if s]
        if requested_scope is None:
            return " ".join(allowed)
        requested = [s for s in requested_scope.split(" ") if s]
        if not requested:
            raise OAuthError("invalid_scope", "Requested scope must not be empty")
        disallowed = [s for s in requested if s not in allowed]
        if disallowed:
            raise OAuthError(
                "invalid_scope",
                f"Scope(s) not permitted for client: {' '.join(disallowed)}",
            )
        return " ".join(requested)

    def _revoke_family(self, family_id: str) -> None:
        for record in self._refresh_tokens.values():
            if record.family_id == family_id:
                record.revoked = True

    def _issue_token_pair(
        self,
        *,
        client_id: str,
        subject: str,
        scope: str,
        resource: str,
        now: int,
        family_id: str | None = None,
    ) -> TokenResponse:
        jti = f"jti_{secrets.token_urlsafe(16)}"
        claims = {
            "iss": self.issuer,
            "sub": subject,
            "aud": resource,
            "client_id": client_id,
            "scope": scope,
            "iat": now,
            "nbf": now,
            "exp": now + self.access_token_ttl,
            "jti": jti,
        }
        access_token = sign_jwt(claims, self._signing_secret)
        raw_refresh = f"rt_{secrets.token_urlsafe(32)}"
        self._refresh_tokens[_hash_secret(raw_refresh)] = RefreshTokenRecord(
            token_hash=_hash_secret(raw_refresh),
            family_id=family_id or f"fam_{secrets.token_urlsafe(12)}",
            client_id=client_id,
            subject=subject,
            scope=scope,
            resource=resource,
            expires_at=now + self.refresh_token_ttl,
        )
        return TokenResponse(
            access_token=access_token,
            token_type="Bearer",
            expires_in=self.access_token_ttl,
            scope=scope,
            refresh_token=raw_refresh,
            resource=resource,
        )
