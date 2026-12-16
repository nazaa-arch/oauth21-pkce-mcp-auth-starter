"use client";

import { useEffect, useId, useState } from "react";
import {
  buildA2AAgentCard,
  buildAuthorizationServerMetadata,
  buildAuthorizationUrl,
  buildProtectedResourceMetadata,
  generatePkcePair,
  parseWwwAuthenticate,
  type PkcePair,
} from "@/lib/oauth21";

const AVAILABLE_SCOPES = [
  "mcp:tools:read",
  "mcp:tools:execute",
  "mcp:resources:read",
  "a2a:tasks:read",
  "a2a:tasks:write",
] as const;

export default function AuthStarterDashboard() {
  const issuerId = useId();
  const resourceId = useId();
  const clientIdInputId = useId();
  const redirectId = useId();
  const urlRegionId = useId();
  const prmRegionId = useId();
  const asRegionId = useId();
  const a2aRegionId = useId();

  const [issuer, setIssuer] = useState("https://auth.example.com");
  const [resource, setResource] = useState("https://mcp.example.com/mcp");
  const [clientId, setClientId] = useState("mcp_demo_client_01");
  const [redirectUri, setRedirectUri] = useState("http://127.0.0.1:5173/callback");
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    "mcp:tools:read",
    "mcp:tools:execute",
    "a2a:tasks:write",
  ]);
  const [pkce, setPkce] = useState<PkcePair | null>(null);
  const [statusMessage, setStatusMessage] = useState("");

  async function regeneratePkce() {
    const pair = await generatePkcePair(64);
    setPkce(pair);
    setStatusMessage("Generated fresh S256 PKCE verifier and challenge.");
  }

  useEffect(() => {
    void regeneratePkce();
  }, []);

  function toggleScope(scope: string) {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((item) => item !== scope) : [...prev, scope]
    );
  }

  const scopeString = selectedScopes.join(" ") || "mcp:tools:read";
  const authUrl = pkce
    ? buildAuthorizationUrl({
        issuer,
        clientId,
        redirectUri,
        codeChallenge: pkce.codeChallenge,
        resource,
        scope: scopeString,
        state: "st_agentic_ai_01",
      })
    : "";

  const protectedResourceMetadata = buildProtectedResourceMetadata(resource, [issuer]);
  const authServerMetadata = buildAuthorizationServerMetadata(issuer);
  const agentCard = buildA2AAgentCard("MCP-A2A Reference Agent", resource, issuer);
  const parsedChallenge = parseWwwAuthenticate(
    `Bearer resource_metadata="${resource.replace(/\/+$/, "")}/.well-known/oauth-protected-resource", error="invalid_token", scope="${scopeString}"`
  );

  return (
    <div className="page-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <header className="site-header">
        <span className="badge">Agentic AI Foundation • MCP + A2A Unified Auth</span>
        <h1 id="main-content" tabIndex={-1}>
          OAuth 2.1 + PKCE Auth Starter
        </h1>
        <p className="subtitle">
          Interactive reference workbench for mandatory S256 PKCE, RFC 8707 Resource
          Indicators, RFC 9728 Protected Resource Metadata, and A2A Agent Card security
          schemes.
        </p>
      </header>

      <main>
        <div className="grid">
          <section className="card" aria-labelledby="config-heading">
            <h2 id="config-heading">1. Client &amp; Resource Configuration</h2>

            <div className="field">
              <label htmlFor={issuerId}>Authorization Server Issuer</label>
              <input
                id={issuerId}
                type="url"
                value={issuer}
                onChange={(e) => setIssuer(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor={resourceId}>MCP / A2A Resource URI (RFC 8707)</label>
              <input
                id={resourceId}
                type="url"
                value={resource}
                onChange={(e) => setResource(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor={clientIdInputId}>Registered Client ID (RFC 7591)</label>
              <input
                id={clientIdInputId}
                type="text"
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor={redirectId}>Loopback or HTTPS Redirect URI</label>
              <input
                id={redirectId}
                type="url"
                value={redirectUri}
                onChange={(e) => setRedirectUri(e.target.value)}
              />
            </div>

            <fieldset>
              <legend>Unified MCP &amp; A2A Scopes</legend>
              <div className="scope-list">
                {AVAILABLE_SCOPES.map((scope) => (
                  <label key={scope} className="scope-item">
                    <input
                      type="checkbox"
                      checked={selectedScopes.includes(scope)}
                      onChange={() => toggleScope(scope)}
                    />
                    <span>{scope}</span>
                  </label>
                ))}
              </div>
            </fieldset>

            <div className="actions">
              <button
                type="button"
                className="btn-primary"
                onClick={() => void regeneratePkce()}
              >
                Regenerate S256 PKCE Pair
              </button>
            </div>
            {statusMessage ? (
              <p className="status-ok" role="status" aria-live="polite">
                {statusMessage}
              </p>
            ) : null}
          </section>

          <section className="card" aria-labelledby="pkce-heading">
            <h2 id="pkce-heading">2. Live PKCE &amp; Authorization Request</h2>
            <p className="subtitle">
              OAuth 2.1 requires <code>code_challenge_method=S256</code> and rejects{" "}
              <code>plain</code>.
            </p>

            <h3 id={urlRegionId}>Generated PKCE + Authorization URL</h3>
            <pre
              className="code-region"
              role="region"
              aria-labelledby={urlRegionId}
              tabIndex={0}
            >
              <code>
                {JSON.stringify(
                  {
                    code_challenge_method: pkce?.codeChallengeMethod ?? "S256",
                    code_verifier: pkce?.codeVerifier ?? "generating...",
                    code_challenge: pkce?.codeChallenge ?? "generating...",
                    authorization_url: authUrl,
                    parsed_401_challenge: parsedChallenge,
                  },
                  null,
                  2
                )}
              </code>
            </pre>
          </section>
        </div>

        <div className="grid">
          <section className="card" aria-labelledby="prm-heading">
            <h2 id="prm-heading">3. RFC 9728 Protected Resource Metadata</h2>
            <h3 id={prmRegionId}>/.well-known/oauth-protected-resource</h3>
            <pre
              className="code-region"
              role="region"
              aria-labelledby={prmRegionId}
              tabIndex={0}
            >
              <code>{JSON.stringify(protectedResourceMetadata, null, 2)}</code>
            </pre>
          </section>

          <section className="card" aria-labelledby="as-heading">
            <h2 id="as-heading">4. RFC 8414 Authorization Server Metadata</h2>
            <h3 id={asRegionId}>/.well-known/oauth-authorization-server</h3>
            <pre
              className="code-region"
              role="region"
              aria-labelledby={asRegionId}
              tabIndex={0}
            >
              <code>{JSON.stringify(authServerMetadata, null, 2)}</code>
            </pre>
          </section>

          <section className="card" aria-labelledby="a2a-heading">
            <h2 id="a2a-heading">5. A2A Agent Card Security Scheme</h2>
            <h3 id={a2aRegionId}>/.well-known/agent.json</h3>
            <pre
              className="code-region"
              role="region"
              aria-labelledby={a2aRegionId}
              tabIndex={0}
            >
              <code>{JSON.stringify(agentCard, null, 2)}</code>
            </pre>
          </section>
        </div>
      </main>

      <footer className="site-footer">
        <p>
          OAuth 2.1 + PKCE MCP &amp; A2A Auth Starter • Run{" "}
          <code>python -m mcp_oauth21 demo</code> or{" "}
          <code>python -m mcp_oauth21 serve</code> for the Python stdlib server.
        </p>
      </footer>
    </div>
  );
}
