"""Command-line interface for mcp_oauth21."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .metadata import (
    build_a2a_agent_card,
    build_authorization_server_metadata,
    build_protected_resource_metadata,
)
from .middleware import MCPResourceGuard, create_demo_http_server
from .pkce import generate_pkce_pair
from .server import OAuth21AuthorizationServer
from .tokens import TokenValidationError, verify_jwt


def _cmd_pkce(args: argparse.Namespace) -> int:
    pair = generate_pkce_pair(length=args.length)
    print(
        json.dumps(
            {
                "code_verifier": pair.code_verifier,
                "code_challenge": pair.code_challenge,
                "code_challenge_method": pair.code_challenge_method,
            },
            indent=2,
        )
    )
    return 0


def _cmd_metadata(args: argparse.Namespace) -> int:
    doc = {
        "oauth_authorization_server": build_authorization_server_metadata(args.issuer),
        "oauth_protected_resource": build_protected_resource_metadata(
            args.resource, [args.issuer]
        ),
        "a2a_agent_card": build_a2a_agent_card(
            args.agent_name, args.resource, args.issuer
        ),
    }
    print(json.dumps(doc, indent=2))
    return 0


def _cmd_verify_token(args: argparse.Namespace) -> int:
    try:
        claims = verify_jwt(
            args.token,
            args.secret.encode("utf-8"),
            expected_issuer=args.issuer,
            expected_audience=args.audience,
        )
    except TokenValidationError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        return 1

    print(
        json.dumps(
            {
                "valid": True,
                "iss": claims.iss,
                "sub": claims.sub,
                "aud": claims.aud,
                "client_id": claims.client_id,
                "scopes": list(claims.scopes),
                "exp": claims.exp,
                "jti": claims.jti,
            },
            indent=2,
        )
    )
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    issuer = args.issuer.rstrip("/")
    mcp_resource = args.resource.rstrip("/")
    auth_server = OAuth21AuthorizationServer(
        issuer=issuer,
        allowed_resources={mcp_resource},
    )
    guard = MCPResourceGuard(
        resource_uri=mcp_resource,
        expected_issuer=issuer,
        signing_secret=auth_server.signing_secret,
        revocation_checker=auth_server.is_jti_revoked,
    )

    # 1. Dynamic Client Registration (RFC 7591)
    client, _ = auth_server.register_client(
        client_name="Claude-Compatible MCP Client",
        redirect_uris=["http://127.0.0.1:5173/callback"],
    )

    # 2. Generate S256 PKCE pair
    pkce = generate_pkce_pair()

    # 3. Unauthenticated probe triggers RFC 9728 WWW-Authenticate discovery
    unauth = guard.authorize_request(None, required_scopes=["mcp:tools:execute"])

    # 4. Authorize with PKCE + RFC 8707 Resource Indicator
    code, redirect_url = auth_server.authorize(
        client_id=client.client_id,
        redirect_uri=client.redirect_uris[0],
        response_type="code",
        code_challenge=pkce.code_challenge,
        code_challenge_method="S256",
        resource=mcp_resource,
        subject="agent-operator@example.org",
        scope="mcp:tools:read mcp:tools:execute",
        state="state_demo_01",
    )

    # 5. Exchange code + code_verifier for audience-bound JWT + rotating refresh token
    token_resp = auth_server.exchange_code(
        grant_type="authorization_code",
        code=code,
        redirect_uri=client.redirect_uris[0],
        client_id=client.client_id,
        code_verifier=pkce.code_verifier,
        resource=mcp_resource,
    )

    # 6. Verify MCP protected call & rotate refresh token
    authorized = guard.authorize_request(
        f"Bearer {token_resp.access_token}",
        required_scopes=["mcp:tools:execute"],
    )
    rotated = auth_server.refresh_access_token(
        grant_type="refresh_token",
        refresh_token=token_resp.refresh_token or "",
        client_id=client.client_id,
        resource=mcp_resource,
    )

    summary = {
        "step_1_dcr_client_id": client.client_id,
        "step_2_pkce_method": pkce.code_challenge_method,
        "step_3_unauth_status": unauth.status_code,
        "step_3_www_authenticate": unauth.www_authenticate,
        "step_4_redirect_url": redirect_url,
        "step_5_token_resource": token_resp.resource,
        "step_6_mcp_call_authorized": authorized.authorized,
        "step_6_subject": authorized.claims.sub if authorized.claims else None,
        "step_6_refresh_rotated": rotated.refresh_token != token_resp.refresh_token,
    }
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    httpd = create_demo_http_server(host=args.host, port=args.port)
    print(
        f"OAuth 2.1 + PKCE MCP/A2A demo server listening on http://{args.host}:{args.port}",
        file=sys.stderr,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp_oauth21",
        description="OAuth 2.1 + PKCE authorization toolkit for MCP & A2A servers",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pkce = sub.add_parser("pkce", help="Generate a PKCE verifier and S256 challenge")
    p_pkce.add_argument("--length", type=int, default=64, help="Verifier length (43-128)")
    p_pkce.set_defaults(func=_cmd_pkce)

    p_meta = sub.add_parser(
        "metadata",
        help="Emit RFC 8414, RFC 9728, and A2A Agent Card discovery metadata",
    )
    p_meta.add_argument("--issuer", default="https://auth.example.com")
    p_meta.add_argument("--resource", default="https://mcp.example.com")
    p_meta.add_argument("--agent-name", default="MCP-A2A Reference Agent")
    p_meta.set_defaults(func=_cmd_metadata)

    p_verify = sub.add_parser("verify-token", help="Verify an HS256 OAuth 2.1 JWT")
    p_verify.add_argument("--token", required=True)
    p_verify.add_argument("--secret", required=True)
    p_verify.add_argument("--issuer", default=None)
    p_verify.add_argument("--audience", default=None)
    p_verify.set_defaults(func=_cmd_verify_token)

    p_demo = sub.add_parser(
        "demo",
        help="Run a full end-to-end OAuth 2.1 + PKCE + MCP resource guard demo",
    )
    p_demo.add_argument("--issuer", default="https://auth.example.com")
    p_demo.add_argument("--resource", default="https://mcp.example.com/mcp")
    p_demo.set_defaults(func=_cmd_demo)

    p_serve = sub.add_parser(
        "serve",
        help="Start a local HTTP OAuth 2.1 + MCP/A2A demo server",
    )
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
