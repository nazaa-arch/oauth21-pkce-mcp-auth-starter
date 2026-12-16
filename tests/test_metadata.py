import unittest

from mcp_oauth21.metadata import (
    build_a2a_agent_card,
    build_authorization_server_metadata,
    build_protected_resource_metadata,
)


class TestMetadata(unittest.TestCase):
    def test_authorization_server_metadata_rfc8414(self) -> None:
        meta = build_authorization_server_metadata("https://auth.example.com/")
        self.assertEqual(meta["issuer"], "https://auth.example.com")
        self.assertEqual(meta["code_challenge_methods_supported"], ["S256"])
        self.assertEqual(meta["response_types_supported"], ["code"])
        self.assertIn("registration_endpoint", meta)
        self.assertTrue(meta["client_id_metadata_document_supported"])

    def test_protected_resource_metadata_rfc9728(self) -> None:
        meta = build_protected_resource_metadata(
            "https://mcp.example.com/mcp/",
            ["https://auth.example.com/"],
        )
        self.assertEqual(meta["resource"], "https://mcp.example.com/mcp")
        self.assertEqual(meta["authorization_servers"], ["https://auth.example.com"])
        self.assertEqual(meta["bearer_methods_supported"], ["header"])

    def test_a2a_agent_card_security_schemes(self) -> None:
        card = build_a2a_agent_card(
            "Billing Agent",
            "https://agent.example.com/a2a/",
            "https://auth.example.com/",
        )
        self.assertEqual(card["name"], "Billing Agent")
        scheme = card["securitySchemes"]["oauth21_pkce"]
        self.assertEqual(scheme["type"], "oauth2")
        self.assertTrue(scheme["x-pkce-required"])
        self.assertEqual(scheme["x-code-challenge-methods"], ["S256"])
        self.assertIn("authorizationCode", scheme["flows"])
        self.assertIn("oauth21_pkce", card["security"][0])


if __name__ == "__main__":
    unittest.main()
