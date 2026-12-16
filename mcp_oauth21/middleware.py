"""MCP & A2A Resource Server Guard + RFC 9728 WWW-Authenticate challenges + stdlib HTTP demo."""

from __future__ import annotations

import json
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .metadata import (
    build_a2a_agent_card,
    build_authorization_server_metadata,
    build_protected_resource_metadata,
)
from .server import OAuth21AuthorizationServer, OAuthError
from .tokens import TokenClaims, TokenValidationError, verify_jwt


@dataclass(frozen=True, slots=True)
class ResourceAuthResult:
    """Result of authorizing an incoming MCP or A2A request."""

    authorized: bool
    status_code: int
    claims: TokenClaims | None = None
    www_authenticate: str | None = None
    error: str | None = None
    error_description: str | None = None


class MCPResourceGuard:
    """Validates Bearer tokens for MCP and A2A endpoints with RFC 9728 challenges."""

    def __init__(
        self,
        resource_uri: str,
        expected_issuer: str,
        signing_secret: bytes,
        *,
        revocation_checker: Any = None,
    ) -> None:
        self.resource_uri = resource_uri.rstrip("/")
        self.expected_issuer = expected_issuer.rstrip("/")
        self._signing_secret = signing_secret
        self._revocation_checker = revocation_checker

    @property
    def resource_metadata_url(self) -> str:
        return f"{self.resource_uri}/.well-known/oauth-protected-resource"

    def build_www_authenticate(
        self,
        *,
        error: str | None = None,
        error_description: str | None = None,
        scope: str | None = None,
    ) -> str:
        parts = [f'resource_metadata="{self.resource_metadata_url}"']
        if error:
            parts.append(f'error="{error}"')
        if error_description:
            escaped = error_description.replace('"', "'")
            parts.append(f'error_description="{escaped}"')
        if scope:
            parts.append(f'scope="{scope}"')
        return "Bearer " + ", ".join(parts)

    def authorize_request(
        self,
        authorization_header: str | None,
        *,
        required_scopes: list[str] | tuple[str, ...] = (),
        now: int | None = None,
    ) -> ResourceAuthResult:
        """Validate Authorization: Bearer <jwt>, RFC 8707 audience, and required scopes."""
        if not authorization_header:
            return ResourceAuthResult(
                authorized=False,
                status_code=401,
                www_authenticate=self.build_www_authenticate(
                    scope=" ".join(required_scopes) if required_scopes else None
                ),
                error="invalid_token",
                error_description="Missing Authorization header",
            )

        scheme, _, token = authorization_header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return ResourceAuthResult(
                authorized=False,
                status_code=401,
                www_authenticate=self.build_www_authenticate(
                    error="invalid_request",
                    error_description="Authorization header must use Bearer scheme",
                ),
                error="invalid_request",
                error_description="Authorization header must use Bearer scheme",
            )

        try:
            claims = verify_jwt(
                token.strip(),
                self._signing_secret,
                expected_issuer=self.expected_issuer,
                expected_audience=self.resource_uri,
                now=now,
            )
        except TokenValidationError as exc:
            return ResourceAuthResult(
                authorized=False,
                status_code=401,
                www_authenticate=self.build_www_authenticate(
                    error="invalid_token",
                    error_description=str(exc),
                ),
                error="invalid_token",
                error_description=str(exc),
            )

        if self._revocation_checker is not None and self._revocation_checker(claims.jti):
            return ResourceAuthResult(
                authorized=False,
                status_code=401,
                www_authenticate=self.build_www_authenticate(
                    error="invalid_token",
                    error_description="Token has been revoked",
                ),
                error="invalid_token",
                error_description="Token has been revoked",
            )

        missing = [s for s in required_scopes if s not in claims.scopes]
        if missing:
            required_str = " ".join(required_scopes)
            return ResourceAuthResult(
                authorized=False,
                status_code=403,
                claims=claims,
                www_authenticate=self.build_www_authenticate(
                    error="insufficient_scope",
                    error_description=f"Missing required scope(s): {' '.join(missing)}",
                    scope=required_str,
                ),
                error="insufficient_scope",
                error_description=f"Missing required scope(s): {' '.join(missing)}",
            )

        return ResourceAuthResult(authorized=True, status_code=200, claims=claims)


def create_demo_http_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    auth_server: OAuth21AuthorizationServer | None = None,
) -> ThreadingHTTPServer:
    """Create a stdlib ThreadingHTTPServer exposing OAuth 2.1 + MCP + A2A endpoints."""
    runtime: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if headers:
                for key, val in headers.items():
                    self.send_header(key, val)
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self) -> None:  # noqa: N802
            base_url = runtime["base_url"]
            server_state: OAuth21AuthorizationServer = runtime["server_state"]
            parsed = urlparse(self.path)
            if parsed.path == "/.well-known/oauth-authorization-server":
                self._send_json(
                    200,
                    build_authorization_server_metadata(server_state.issuer),
                )
                return
            if parsed.path == "/.well-known/oauth-protected-resource":
                self._send_json(
                    200,
                    build_protected_resource_metadata(
                        f"{base_url}/mcp",
                        [server_state.issuer],
                    ),
                )
                return
            if parsed.path == "/.well-known/agent.json":
                self._send_json(
                    200,
                    build_a2a_agent_card(
                        "MCP-A2A Reference Agent",
                        f"{base_url}/a2a",
                        server_state.issuer,
                    ),
                )
                return
            if parsed.path == "/authorize":
                qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                try:
                    code, redirect_to = server_state.authorize(
                        client_id=qs.get("client_id", ""),
                        redirect_uri=qs.get("redirect_uri", ""),
                        response_type=qs.get("response_type", ""),
                        code_challenge=qs.get("code_challenge", ""),
                        code_challenge_method=qs.get("code_challenge_method", ""),
                        resource=qs.get("resource", ""),
                        subject=qs.get("subject", "demo-user@agentic.foundation"),
                        scope=qs.get("scope"),
                        state=qs.get("state"),
                    )
                    self._send_json(
                        200,
                        {"code": code, "redirect_uri": redirect_to},
                    )
                except OAuthError as exc:
                    self._send_json(exc.status_code, exc.to_dict())
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            server_state: OAuth21AuthorizationServer = runtime["server_state"]
            mcp_guard: MCPResourceGuard = runtime["mcp_guard"]
            a2a_guard: MCPResourceGuard = runtime["a2a_guard"]
            parsed = urlparse(self.path)
            raw_body = self._read_body()
            content_type = self.headers.get("Content-Type", "")

            if parsed.path == "/register":
                try:
                    data = json.loads(raw_body.decode("utf-8") or "{}")
                    reg, secret = server_state.register_client(
                        client_name=data.get("client_name", "unnamed-mcp-client"),
                        redirect_uris=data.get("redirect_uris", []),
                        scope=data.get(
                            "scope",
                            "mcp:tools:read mcp:tools:execute a2a:tasks:read a2a:tasks:write",
                        ),
                        token_endpoint_auth_method=data.get(
                            "token_endpoint_auth_method", "none"
                        ),
                    )
                    resp: dict[str, Any] = {
                        "client_id": reg.client_id,
                        "client_name": reg.client_name,
                        "redirect_uris": list(reg.redirect_uris),
                        "token_endpoint_auth_method": reg.token_endpoint_auth_method,
                        "scope": reg.scope,
                    }
                    if secret is not None:
                        resp["client_secret"] = secret
                    self._send_json(201, resp)
                except (OAuthError, json.JSONDecodeError) as exc:
                    payload = (
                        exc.to_dict()
                        if isinstance(exc, OAuthError)
                        else {"error": "invalid_client_metadata"}
                    )
                    status = exc.status_code if isinstance(exc, OAuthError) else 400
                    self._send_json(status, payload)
                return

            if parsed.path == "/token":
                if "application/json" in content_type:
                    params = json.loads(raw_body.decode("utf-8") or "{}")
                else:
                    params = {
                        k: v[0]
                        for k, v in parse_qs(raw_body.decode("utf-8")).items()
                    }
                try:
                    grant_type = params.get("grant_type", "")
                    if grant_type == "authorization_code":
                        tok = server_state.exchange_code(
                            grant_type=grant_type,
                            code=params.get("code", ""),
                            redirect_uri=params.get("redirect_uri", ""),
                            client_id=params.get("client_id", ""),
                            code_verifier=params.get("code_verifier", ""),
                            resource=params.get("resource"),
                            client_secret=params.get("client_secret"),
                        )
                    elif grant_type == "refresh_token":
                        tok = server_state.refresh_access_token(
                            grant_type=grant_type,
                            refresh_token=params.get("refresh_token", ""),
                            client_id=params.get("client_id", ""),
                            scope=params.get("scope"),
                            resource=params.get("resource"),
                            client_secret=params.get("client_secret"),
                        )
                    else:
                        raise OAuthError(
                            "unsupported_grant_type",
                            "Supported grants: authorization_code, refresh_token",
                        )
                    self._send_json(200, tok.to_dict())
                except OAuthError as exc:
                    self._send_json(exc.status_code, exc.to_dict())
                return

            if parsed.path == "/mcp":
                auth = mcp_guard.authorize_request(
                    self.headers.get("Authorization"),
                    required_scopes=["mcp:tools:execute"],
                )
                if not auth.authorized:
                    headers = (
                        {"WWW-Authenticate": auth.www_authenticate}
                        if auth.www_authenticate
                        else None
                    )
                    self._send_json(
                        auth.status_code,
                        {
                            "error": auth.error,
                            "error_description": auth.error_description,
                        },
                        headers=headers,
                    )
                    return
                body = json.loads(raw_body.decode("utf-8") or "{}")
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id", 1),
                        "result": {
                            "tool": body.get("method", "tools/call"),
                            "subject": auth.claims.sub if auth.claims else "",
                            "scopes": list(auth.claims.scopes) if auth.claims else [],
                            "status": "authorized",
                        },
                    },
                )
                return

            if parsed.path == "/a2a":
                auth = a2a_guard.authorize_request(
                    self.headers.get("Authorization"),
                    required_scopes=["a2a:tasks:write"],
                )
                if not auth.authorized:
                    headers = (
                        {"WWW-Authenticate": auth.www_authenticate}
                        if auth.www_authenticate
                        else None
                    )
                    self._send_json(
                        auth.status_code,
                        {
                            "error": auth.error,
                            "error_description": auth.error_description,
                        },
                        headers=headers,
                    )
                    return
                body = json.loads(raw_body.decode("utf-8") or "{}")
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id", 1),
                        "result": {
                            "taskState": "submitted",
                            "subject": auth.claims.sub if auth.claims else "",
                            "audience": auth.claims.aud if auth.claims else "",
                        },
                    },
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    httpd = ThreadingHTTPServer((host, port), Handler)
    actual_port = httpd.server_address[1]
    base_url = f"http://{host}:{actual_port}"
    server_state = auth_server or OAuth21AuthorizationServer(
        issuer=base_url,
        allowed_resources={base_url, f"{base_url}/mcp", f"{base_url}/a2a"},
    )
    runtime["base_url"] = base_url
    runtime["server_state"] = server_state
    runtime["mcp_guard"] = MCPResourceGuard(
        resource_uri=f"{base_url}/mcp",
        expected_issuer=server_state.issuer,
        signing_secret=server_state.signing_secret,
        revocation_checker=server_state.is_jti_revoked,
    )
    runtime["a2a_guard"] = MCPResourceGuard(
        resource_uri=f"{base_url}/a2a",
        expected_issuer=server_state.issuer,
        signing_secret=server_state.signing_secret,
        revocation_checker=server_state.is_jti_revoked,
    )
    return httpd
