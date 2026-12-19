# OAuth 2.1 + PKCE MCP Auth Starter Template

[![CI](https://github.com/nazaa-arch/oauth21-pkce-mcp-auth-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/oauth21-pkce-mcp-auth-starter/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A clean, zero-dependency Python + TypeScript/Next.js starter repository implementing **OAuth 2.1 + mandatory S256 PKCE** for **Model Context Protocol (MCP)** and **Agent-to-Agent (A2A)** servers aligned with the unified authorization standards under the **Agentic AI Foundation**.

## Purpose

Modern agentic systems expose tools via MCP and collaborate across agents via A2A. Securing both surfaces consistently requires:

1. **OAuth 2.1 Authorization Code Flow with mandatory `S256` PKCE** (`plain` is rejected).
2. **RFC 9728 Protected Resource Metadata** (`/.well-known/oauth-protected-resource`) and `WWW-Authenticate` Bearer discovery challenges.
3. **RFC 8414 Authorization Server Metadata** (`/.well-known/oauth-authorization-server`).
4. **RFC 7591 Dynamic Client Registration (DCR)** with strict HTTPS / loopback redirect URI validation.
5. **RFC 8707 Resource Indicators** (`resource` parameter -> `aud` JWT claim binding) to prevent cross-server token replay.
6. **Refresh Token Rotation with Reuse Detection** (replaying a rotated refresh token revokes the entire token family).
7. **A2A Agent Card `securitySchemes`** (`/.well-known/agent.json`) unified with MCP scopes.

## Repository Structure

```text
oauth21-pkce-mcp-auth-starter/
├── mcp_oauth21/                  # Zero-dependency Python 3.11+ package (stdlib only)
│   ├── __init__.py               # Public API exports
│   ├── __main__.py               # `python -m mcp_oauth21` entrypoint
│   ├── cli.py                    # CLI commands: pkce, metadata, verify-token, demo, serve
│   ├── metadata.py               # RFC 8414, RFC 9728, and A2A Agent Card builders
│   ├── middleware.py             # MCPResourceGuard + stdlib HTTP demo server
│   ├── pkce.py                   # RFC 7636 / OAuth 2.1 S256 PKCE generator & verifier
│   ├── server.py                 # In-memory OAuth 2.1 Authorization Server + DCR + rotation
│   └── tokens.py                 # Stdlib HS256 JWT signing & claim validation
├── src/                          # TypeScript / Next.js 15 App Router starter UI
│   ├── app/
│   │   ├── globals.css
│   │   ├── layout.tsx
│   │   └── page.tsx              # Interactive OAuth 2.1 + PKCE & Metadata Workbench
│   └── lib/
│       └── oauth21.ts            # Web Crypto PKCE + Metadata + WWW-Authenticate parser
├── tests/                        # Python unittest suite
│   ├── test_metadata.py
│   ├── test_pkce.py
│   ├── test_server_and_guard.py
│   └── test_tokens.py
├── LICENSE
├── next.config.ts
├── package.json
├── pyproject.toml
└── tsconfig.json
```

## Installation

### Python (Zero External Dependencies)

Requires **Python 3.11+**. No `pip install` is required to run the package, CLI, or tests.

```bash
git clone https://github.com/<your-username>/oauth21-pkce-mcp-auth-starter.git
cd oauth21-pkce-mcp-auth-starter
```

### TypeScript / Next.js Starter UI (Optional)

```bash
npm install
npm run dev
```

Open `http://localhost:3000` to inspect live Web Crypto `S256` PKCE generation, authorization URLs, RFC 9728 / RFC 8414 metadata, and A2A Agent Card `securitySchemes`.

## Usage Examples

### 1. Run the End-to-End CLI Demo

```bash
python -m mcp_oauth21 demo
```

This runs a full cycle: Dynamic Client Registration -> `S256` PKCE generation -> unauthenticated 401 `WWW-Authenticate` probe -> authorization code issuance -> PKCE exchange for an audience-bound JWT -> protected MCP call -> refresh token rotation.

### 2. Generate a PKCE Verifier & S256 Challenge

```bash
python -m mcp_oauth21 pkce --length 64
```

### 3. Emit Unified Discovery Metadata (RFC 8414, RFC 9728, A2A Agent Card)

```bash
python -m mcp_oauth21 metadata \
  --issuer https://auth.example.com \
  --resource https://mcp.example.com/mcp \
  --agent-name "Workspace Agent"
```

### 4. Start the Local HTTP Demo Server

```bash
python -m mcp_oauth21 serve --host 127.0.0.1 --port 8787
```

Exposed endpoints:
- `GET /.well-known/oauth-authorization-server`
- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/agent.json`
- `POST /register`
- `GET /authorize`
- `POST /token`
- `POST /mcp` (requires `mcp:tools:execute` scope + `/mcp` audience)
- `POST /a2a` (requires `a2a:tasks:write` scope + `/a2a` audience)

### 5. Use as a Python Library

```python
from mcp_oauth21 import (
    MCPResourceGuard,
    OAuth21AuthorizationServer,
    generate_pkce_pair,
)

issuer = "https://auth.example.com"
mcp_resource = "https://mcp.example.com/mcp"

server = OAuth21AuthorizationServer(
    issuer=issuer,
    allowed_resources={mcp_resource},
)
guard = MCPResourceGuard(
    resource_uri=mcp_resource,
    expected_issuer=issuer,
    signing_secret=server.signing_secret,
    revocation_checker=server.is_jti_revoked,
)

client, _ = server.register_client("My MCP Client", ["http://127.0.0.1:5173/callback"])
pkce = generate_pkce_pair()

code, _ = server.authorize(
    client_id=client.client_id,
    redirect_uri="http://127.0.0.1:5173/callback",
    response_type="code",
    code_challenge=pkce.code_challenge,
    code_challenge_method="S256",
    resource=mcp_resource,
    subject="user@example.com",
    scope="mcp:tools:read mcp:tools:execute",
)

tokens = server.exchange_code(
    grant_type="authorization_code",
    code=code,
    redirect_uri="http://127.0.0.1:5173/callback",
    client_id=client.client_id,
    code_verifier=pkce.code_verifier,
    resource=mcp_resource,
)

auth_result = guard.authorize_request(
    f"Bearer {tokens.access_token}",
    required_scopes=["mcp:tools:execute"],
)
assert auth_result.authorized
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — Copyright (c) 2026 Muhammad Naza Firmansyah. See [LICENSE](LICENSE).
