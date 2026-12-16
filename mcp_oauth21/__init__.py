"""OAuth 2.1 + PKCE authorization starter for MCP and A2A servers."""

from .metadata import (
    build_a2a_agent_card,
    build_authorization_server_metadata,
    build_protected_resource_metadata,
)
from .middleware import MCPResourceGuard, ResourceAuthResult
from .pkce import (
    PKCEPair,
    derive_code_challenge,
    generate_code_verifier,
    generate_pkce_pair,
    verify_pkce_challenge,
)
from .server import (
    AuthorizationCodeRecord,
    ClientRegistration,
    OAuth21AuthorizationServer,
    OAuthError,
    TokenResponse,
)
from .tokens import TokenClaims, decode_jwt_unverified, sign_jwt, verify_jwt

__all__ = [
    "AuthorizationCodeRecord",
    "ClientRegistration",
    "MCPResourceGuard",
    "OAuth21AuthorizationServer",
    "OAuthError",
    "PKCEPair",
    "ResourceAuthResult",
    "TokenClaims",
    "TokenResponse",
    "build_a2a_agent_card",
    "build_authorization_server_metadata",
    "build_protected_resource_metadata",
    "decode_jwt_unverified",
    "derive_code_challenge",
    "generate_code_verifier",
    "generate_pkce_pair",
    "sign_jwt",
    "verify_jwt",
    "verify_pkce_challenge",
]
