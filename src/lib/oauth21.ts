/**
 * OAuth 2.1 + PKCE (S256) utilities and Agentic AI Foundation unified
 * MCP / A2A metadata builders for TypeScript & Next.js.
 */

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
}

export interface AuthorizationUrlParams {
  issuer: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string;
  scope: string;
  state: string;
}

export interface WwwAuthenticateChallenge {
  scheme: string;
  resourceMetadata?: string;
  error?: string;
  errorDescription?: string;
  scope?: string;
}

const VERIFIER_CHARSET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Generate a cryptographically random RFC 7636 code verifier (43-128 chars).
 */
export function generateCodeVerifier(length = 64): string {
  if (length < 43 || length > 128) {
    throw new RangeError("PKCE code_verifier length must be between 43 and 128");
  }
  const randomBytes = new Uint8Array(length);
  crypto.getRandomValues(randomBytes);
  let verifier = "";
  for (let i = 0; i < length; i += 1) {
    verifier += VERIFIER_CHARSET[randomBytes[i] % VERIFIER_CHARSET.length];
  }
  return verifier;
}

/**
 * Derive an S256 PKCE code challenge using Web Crypto SHA-256.
 */
export async function deriveCodeChallenge(verifier: string): Promise<string> {
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) {
    throw new Error("Invalid PKCE code_verifier format or length");
  }
  const encoded = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return toBase64Url(new Uint8Array(digest));
}

export async function generatePkcePair(length = 64): Promise<PkcePair> {
  const codeVerifier = generateCodeVerifier(length);
  const codeChallenge = await deriveCodeChallenge(codeVerifier);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
  };
}

export function buildAuthorizationUrl(params: AuthorizationUrlParams): string {
  const base = params.issuer.replace(/\/+$/, "");
  const query = new URLSearchParams({
    response_type: "code",
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    scope: params.scope,
    state: params.state,
    code_challenge: params.codeChallenge,
    code_challenge_method: "S256",
    resource: params.resource.replace(/\/+$/, ""),
  });
  return `${base}/authorize?${query.toString()}`;
}

export function buildProtectedResourceMetadata(
  resource: string,
  authorizationServers: string[],
  scopesSupported: string[] = [
    "mcp:tools:read",
    "mcp:tools:execute",
    "mcp:resources:read",
    "a2a:tasks:read",
    "a2a:tasks:write",
  ]
) {
  const canonicalResource = resource.replace(/\/+$/, "");
  return {
    resource: canonicalResource,
    resource_name: "MCP & A2A Protected Resource",
    authorization_servers: authorizationServers.map((s) => s.replace(/\/+$/, "")),
    bearer_methods_supported: ["header"],
    scopes_supported: scopesSupported,
    resource_documentation: `${canonicalResource}/docs`,
  };
}

export function buildAuthorizationServerMetadata(
  issuer: string,
  scopesSupported: string[] = [
    "mcp:tools:read",
    "mcp:tools:execute",
    "mcp:resources:read",
    "a2a:tasks:read",
    "a2a:tasks:write",
  ]
) {
  const base = issuer.replace(/\/+$/, "");
  return {
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    registration_endpoint: `${base}/register`,
    revocation_endpoint: `${base}/revoke`,
    introspection_endpoint: `${base}/introspect`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
    scopes_supported: scopesSupported,
    client_id_metadata_document_supported: true,
  };
}

export function buildA2AAgentCard(
  agentName: string,
  agentUrl: string,
  issuer: string
) {
  const baseAgent = agentUrl.replace(/\/+$/, "");
  const baseIssuer = issuer.replace(/\/+$/, "");
  return {
    name: agentName,
    description: "A2A & MCP agent protected by unified OAuth 2.1 + PKCE",
    url: baseAgent,
    version: "0.1.0",
    protocolVersion: "0.2.5",
    securitySchemes: {
      oauth21_pkce: {
        type: "oauth2",
        flows: {
          authorizationCode: {
            authorizationUrl: `${baseIssuer}/authorize`,
            tokenUrl: `${baseIssuer}/token`,
            refreshUrl: `${baseIssuer}/token`,
            scopes: {
              "mcp:tools:read": "Inspect available MCP tools and schemas",
              "mcp:tools:execute": "Execute MCP tools on behalf of the user",
              "a2a:tasks:read": "Read delegated A2A task status and artifacts",
              "a2a:tasks:write": "Submit and cancel A2A agent tasks",
            },
          },
        },
        "x-pkce-required": true,
        "x-code-challenge-methods": ["S256"],
        "x-protected-resource-metadata": `${baseAgent}/.well-known/oauth-protected-resource`,
      },
    },
    security: [
      {
        oauth21_pkce: [
          "mcp:tools:read",
          "mcp:tools:execute",
          "a2a:tasks:read",
          "a2a:tasks:write",
        ],
      },
    ],
  };
}

/**
 * Parse an RFC 9728 `WWW-Authenticate: Bearer ...` challenge header.
 */
export function parseWwwAuthenticate(header: string): WwwAuthenticateChallenge {
  const trimmed = header.trim();
  const [scheme, ...rest] = trimmed.split(/\s+/);
  const paramString = rest.join(" ");
  const result: WwwAuthenticateChallenge = { scheme: scheme || "Bearer" };

  const pairRegex = /([a-zA-Z0-9_]+)="([^"]*)"/g;
  let match: RegExpExecArray | null = pairRegex.exec(paramString);
  while (match !== null) {
    const [, key, value] = match;
    if (key === "resource_metadata") result.resourceMetadata = value;
    else if (key === "error") result.error = value;
    else if (key === "error_description") result.errorDescription = value;
    else if (key === "scope") result.scope = value;
    match = pairRegex.exec(paramString);
  }
  return result;
}
