import json
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from mcp_oauth21.middleware import MCPResourceGuard, create_demo_http_server
from mcp_oauth21.pkce import generate_pkce_pair
from mcp_oauth21.server import OAuth21AuthorizationServer, OAuthError


class TestServerAndGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.issuer = "https://auth.example.com"
        self.mcp_resource = "https://mcp.example.com/mcp"
        self.a2a_resource = "https://agent.example.com/a2a"
        self.server = OAuth21AuthorizationServer(
            issuer=self.issuer,
            allowed_resources={self.mcp_resource, self.a2a_resource},
            access_token_ttl=300,
            refresh_token_ttl=3600,
            auth_code_ttl=60,
        )
        self.mcp_guard = MCPResourceGuard(
            resource_uri=self.mcp_resource,
            expected_issuer=self.issuer,
            signing_secret=self.server.signing_secret,
            revocation_checker=self.server.is_jti_revoked,
        )
        self.a2a_guard = MCPResourceGuard(
            resource_uri=self.a2a_resource,
            expected_issuer=self.issuer,
            signing_secret=self.server.signing_secret,
            revocation_checker=self.server.is_jti_revoked,
        )

    def test_full_pkce_flow_and_audience_isolation(self) -> None:
        reg, _ = self.server.register_client(
            "Test MCP Client",
            ["http://127.0.0.1:5173/callback"],
        )
        pkce = generate_pkce_pair()
        now = 1_760_000_000

        code, redirect_url = self.server.authorize(
            client_id=reg.client_id,
            redirect_uri="http://127.0.0.1:5173/callback",
            response_type="code",
            code_challenge=pkce.code_challenge,
            code_challenge_method="S256",
            resource=self.mcp_resource,
            subject="alice@agentic.dev",
            scope="mcp:tools:read mcp:tools:execute",
            state="xyz",
            now=now,
        )
        self.assertIn("state=xyz", redirect_url)

        tokens = self.server.exchange_code(
            grant_type="authorization_code",
            code=code,
            redirect_uri="http://127.0.0.1:5173/callback",
            client_id=reg.client_id,
            code_verifier=pkce.code_verifier,
            resource=self.mcp_resource,
            now=now + 5,
        )

        # Authorized on MCP resource with matching scope
        ok = self.mcp_guard.authorize_request(
            f"Bearer {tokens.access_token}",
            required_scopes=["mcp:tools:execute"],
            now=now + 10,
        )
        self.assertTrue(ok.authorized)
        self.assertEqual(ok.claims.sub, "alice@agentic.dev")

        # Insufficient scope triggers 403 + RFC 9728 WWW-Authenticate
        forbidden = self.mcp_guard.authorize_request(
            f"Bearer {tokens.access_token}",
            required_scopes=["a2a:tasks:write"],
            now=now + 10,
        )
        self.assertFalse(forbidden.authorized)
        self.assertEqual(forbidden.status_code, 403)
        self.assertIn('error="insufficient_scope"', forbidden.www_authenticate or "")

        # Audience isolation: MCP token must be rejected by A2A resource server
        wrong_aud = self.a2a_guard.authorize_request(
            f"Bearer {tokens.access_token}",
            required_scopes=[],
            now=now + 10,
        )
        self.assertFalse(wrong_aud.authorized)
        self.assertEqual(wrong_aud.status_code, 401)
        self.assertIn("resource_metadata=", wrong_aud.www_authenticate or "")

    def test_authorization_code_cannot_be_replayed(self) -> None:
        reg, _ = self.server.register_client("Client", ["https://client.example.com/cb"])
        pkce = generate_pkce_pair()
        code, _ = self.server.authorize(
            client_id=reg.client_id,
            redirect_uri="https://client.example.com/cb",
            response_type="code",
            code_challenge=pkce.code_challenge,
            code_challenge_method="S256",
            resource=self.mcp_resource,
            subject="bob",
        )
        self.server.exchange_code(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://client.example.com/cb",
            client_id=reg.client_id,
            code_verifier=pkce.code_verifier,
        )
        with self.assertRaises(OAuthError) as ctx:
            self.server.exchange_code(
                grant_type="authorization_code",
                code=code,
                redirect_uri="https://client.example.com/cb",
                client_id=reg.client_id,
                code_verifier=pkce.code_verifier,
            )
        self.assertEqual(ctx.exception.error, "invalid_grant")

    def test_refresh_token_rotation_and_reuse_revokes_family(self) -> None:
        reg, secret = self.server.register_client(
            "Confidential Client",
            ["https://client.example.com/cb"],
            token_endpoint_auth_method="client_secret_post",
        )
        pkce = generate_pkce_pair()
        now = 1_760_000_000
        code, _ = self.server.authorize(
            client_id=reg.client_id,
            redirect_uri="https://client.example.com/cb",
            response_type="code",
            code_challenge=pkce.code_challenge,
            code_challenge_method="S256",
            resource=self.mcp_resource,
            subject="carol",
            now=now,
        )
        tok1 = self.server.exchange_code(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://client.example.com/cb",
            client_id=reg.client_id,
            code_verifier=pkce.code_verifier,
            client_secret=secret,
            now=now + 1,
        )
        tok2 = self.server.refresh_access_token(
            grant_type="refresh_token",
            refresh_token=tok1.refresh_token or "",
            client_id=reg.client_id,
            client_secret=secret,
            now=now + 20,
        )
        self.assertNotEqual(tok1.refresh_token, tok2.refresh_token)

        # Replaying tok1.refresh_token must fail AND revoke tok2.refresh_token's family
        with self.assertRaises(OAuthError):
            self.server.refresh_access_token(
                grant_type="refresh_token",
                refresh_token=tok1.refresh_token or "",
                client_id=reg.client_id,
                client_secret=secret,
                now=now + 30,
            )
        with self.assertRaises(OAuthError):
            self.server.refresh_access_token(
                grant_type="refresh_token",
                refresh_token=tok2.refresh_token or "",
                client_id=reg.client_id,
                client_secret=secret,
                now=now + 31,
            )

    def test_revocation_and_introspection(self) -> None:
        reg, _ = self.server.register_client("Client", ["http://localhost:3000/cb"])
        pkce = generate_pkce_pair()
        now = 1_760_000_000
        code, _ = self.server.authorize(
            client_id=reg.client_id,
            redirect_uri="http://localhost:3000/cb",
            response_type="code",
            code_challenge=pkce.code_challenge,
            code_challenge_method="S256",
            resource=self.mcp_resource,
            subject="dave",
            now=now,
        )
        tok = self.server.exchange_code(
            grant_type="authorization_code",
            code=code,
            redirect_uri="http://localhost:3000/cb",
            client_id=reg.client_id,
            code_verifier=pkce.code_verifier,
            now=now + 1,
        )
        self.assertTrue(self.server.introspect_token(tok.access_token, now=now + 5)["active"])
        self.server.revoke_token(tok.access_token)
        self.assertFalse(self.server.introspect_token(tok.access_token, now=now + 5)["active"])
        guard_res = self.mcp_guard.authorize_request(
            f"Bearer {tok.access_token}", now=now + 5
        )
        self.assertFalse(guard_res.authorized)
        self.assertEqual(guard_res.status_code, 401)

    def test_rejects_insecure_redirect_uris_and_plain_pkce(self) -> None:
        with self.assertRaises(OAuthError):
            self.server.register_client("Bad", ["http://evil.example.com/cb"])
        with self.assertRaises(OAuthError):
            self.server.register_client("BadFrag", ["https://app.example.com/cb#frag"])

        reg, _ = self.server.register_client("Good", ["https://app.example.com/cb"])
        with self.assertRaises(OAuthError):
            self.server.authorize(
                client_id=reg.client_id,
                redirect_uri="https://app.example.com/cb",
                response_type="code",
                code_challenge="plain-verifier-of-43-characters-minimum-len",
                code_challenge_method="plain",
                resource=self.mcp_resource,
                subject="eve",
            )

    def test_http_demo_server_end_to_end(self) -> None:
        httpd = create_demo_http_server(host="127.0.0.1", port=0)
        port = httpd.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. Discovery endpoints
            with urlopen(f"{base}/.well-known/oauth-protected-resource") as resp:
                prm = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(prm["resource"], f"{base}/mcp")

            with urlopen(f"{base}/.well-known/agent.json") as resp:
                card = json.loads(resp.read().decode("utf-8"))
                self.assertIn("oauth21_pkce", card["securitySchemes"])

            # 2. Unauthenticated /mcp returns 401 with WWW-Authenticate
            req_unauth = Request(
                f"{base}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call"}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as err_ctx:
                urlopen(req_unauth)
            self.assertEqual(err_ctx.exception.code, 401)
            self.assertIn(
                "oauth-protected-resource",
                err_ctx.exception.headers.get("WWW-Authenticate", ""),
            )

            # 3. DCR -> Authorize -> Token -> Call /mcp
            reg_req = Request(
                f"{base}/register",
                data=json.dumps(
                    {
                        "client_name": "HTTP Test Client",
                        "redirect_uris": ["http://127.0.0.1:5173/cb"],
                    }
                ).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(reg_req) as resp:
                client = json.loads(resp.read().decode("utf-8"))

            pkce = generate_pkce_pair()
            auth_url = (
                f"{base}/authorize?response_type=code"
                f"&client_id={client['client_id']}"
                f"&redirect_uri=http://127.0.0.1:5173/cb"
                f"&code_challenge={pkce.code_challenge}"
                f"&code_challenge_method=S256"
                f"&resource={base}/mcp"
                f"&scope=mcp:tools:execute"
            )
            with urlopen(auth_url) as resp:
                auth_data = json.loads(resp.read().decode("utf-8"))

            tok_req = Request(
                f"{base}/token",
                data=json.dumps(
                    {
                        "grant_type": "authorization_code",
                        "code": auth_data["code"],
                        "redirect_uri": "http://127.0.0.1:5173/cb",
                        "client_id": client["client_id"],
                        "code_verifier": pkce.code_verifier,
                        "resource": f"{base}/mcp",
                    }
                ).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(tok_req) as resp:
                tokens = json.loads(resp.read().decode("utf-8"))

            mcp_req = Request(
                f"{base}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call"}).encode(),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {tokens['access_token']}",
                },
                method="POST",
            )
            with urlopen(mcp_req) as resp:
                mcp_res = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(mcp_res["result"]["status"], "authorized")
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
