"""Standards-compliant discovery metadata for MCP & A2A under Agentic AI Foundation."""

from __future__ import annotations

from typing import Any


def build_authorization_server_metadata(
    issuer: str,
    *,
    scopes_supported: list[str] | None = None,
    enable_dcr: bool = True,
) -> dict[str, Any]:
    """Build RFC 8414 OAuth 2.1 Authorization Server Metadata."""
    base = issuer.rstrip("/")
    metadata: dict[str, Any] = {
        "issuer": base,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "revocation_endpoint": f"{base}/revoke",
        "introspection_endpoint": f"{base}/introspect",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "scopes_supported": scopes_supported
        or [
            "mcp:tools:read",
            "mcp:tools:execute",
            "mcp:resources:read",
            "a2a:tasks:read",
            "a2a:tasks:write",
        ],
        "require_pushed_authorization_requests": False,
        "client_id_metadata_document_supported": True,
    }
    if enable_dcr:
        metadata["registration_endpoint"] = f"{base}/register"
    return metadata


def build_protected_resource_metadata(
    resource: str,
    authorization_servers: list[str],
    *,
    scopes_supported: list[str] | None = None,
    resource_name: str = "MCP & A2A Protected Resource",
) -> dict[str, Any]:
    """Build RFC 9728 OAuth 2.0 Protected Resource Metadata for MCP/A2A servers."""
    return {
        "resource": resource.rstrip("/"),
        "resource_name": resource_name,
        "authorization_servers": [s.rstrip("/") for s in authorization_servers],
        "bearer_methods_supported": ["header"],
        "scopes_supported": scopes_supported
        or [
            "mcp:tools:read",
            "mcp:tools:execute",
            "mcp:resources:read",
            "a2a:tasks:read",
            "a2a:tasks:write",
        ],
        "resource_documentation": f"{resource.rstrip('/')}/docs",
    }


def build_a2a_agent_card(
    agent_name: str,
    agent_url: str,
    issuer: str,
    *,
    description: str = "A2A & MCP agent protected by unified OAuth 2.1 + PKCE",
    scopes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build an A2A Agent Card declaring unified OAuth 2.1 + PKCE securitySchemes."""
    base_agent = agent_url.rstrip("/")
    base_issuer = issuer.rstrip("/")
    resolved_scopes = scopes or {
        "mcp:tools:read": "Inspect available MCP tools and schemas",
        "mcp:tools:execute": "Execute MCP tools on behalf of the user",
        "a2a:tasks:read": "Read delegated A2A task status and artifacts",
        "a2a:tasks:write": "Submit and cancel A2A agent tasks",
    }
    return {
        "name": agent_name,
        "description": description,
        "url": base_agent,
        "version": "0.1.0",
        "protocolVersion": "0.2.5",
        "capabilities": {
            "streaming": True,
            "pushNotifications": False,
            "stateTransitionHistory": True,
        },
        "securitySchemes": {
            "oauth21_pkce": {
                "type": "oauth2",
                "description": (
                    "OAuth 2.1 Authorization Code + mandatory S256 PKCE "
                    "with RFC 8707 resource binding"
                ),
                "flows": {
                    "authorizationCode": {
                        "authorizationUrl": f"{base_issuer}/authorize",
                        "tokenUrl": f"{base_issuer}/token",
                        "refreshUrl": f"{base_issuer}/token",
                        "scopes": resolved_scopes,
                    }
                },
                "x-pkce-required": True,
                "x-code-challenge-methods": ["S256"],
                "x-protected-resource-metadata": f"{base_agent}/.well-known/oauth-protected-resource",
            }
        },
        "security": [{"oauth21_pkce": list(resolved_scopes.keys())}],
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
    }
