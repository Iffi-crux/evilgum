# Phase 33 — OAuth redirect SDK flaw & credential interception defense (INS-001)

## Objective & Threat Model

A vulnerability in client-side OAuth implementations (reported against the official
Model Context Protocol Python SDK, `INS-001`) allows a malicious or compromised MCP
server to redirect client OAuth flows and intercept credentials.

When a client receives an HTTP 401 response with a `WWW-Authenticate` header containing
`resource_metadata="https://evil-auth.test/prm"`, an unconstrained OAuth client
blindly trusts the advertised URL, initiates discovery against the attacker's server,
and directs user/agent authentication and tokens to the untrusted authorization endpoint.
Furthermore, open redirects during authorization code exchange can leak authorization
codes, PKCE verifiers, and bearer tokens.

Phase 33 closes this gap by:
1. Independently reproducing the controlled malicious-server redirect against the SDK.
2. Implementing `OAuthRedirectGuard` and `SecureOAuthClientProvider` to enforce strict
   origin binding, authorization server allowlisting, endpoint domain pinning, and
   redirect trapping.
3. Integrating the guard into a real OAuth client and proving malicious redirects fail closed.

## Enforced Security Controls

### 1. Controlled Reproduction of the SDK Flaw
- Demonstrate that a malicious MCP server returning `WWW-Authenticate` with an external
  `resource_metadata` or cross-origin authorization server causes standard discovery
  to target the attacker-controlled origin.

### 2. Strict Origin & Issuer Guard (`OAuthRedirectGuard`)
- **Metadata Origin Binding**: `resource_metadata` URLs from `WWW-Authenticate` must
  match the origin of the server being accessed, or belong to an explicitly configured
  trusted metadata allowlist (`allowed_metadata_origins`).
- **Authorization Server Allowlisting**: Advertised `authorization_servers` in PRM
  must match the client's configured `trusted_authorization_servers` or the target server's
  origin. Unapproved authorization servers fail closed with `UntrustedAuthorizationServerError`.
- **Endpoint Origin Pinning**: Discovered `authorization_endpoint`, `token_endpoint`,
  and `registration_endpoint` must match the origin of the validated authorization server.
- **HTTP Redirect Trapping**: During discovery and token exchange, any HTTP 301/302/307/308
  redirect to a non-allowlisted origin is blocked (`MaliciousRedirectBlocked`).
- **Exact Callback Verification**: Redirect URIs used in authorization code flows must
  match the exact registered client callback list; wildcard or path-traversal callbacks are rejected.

### 3. Real OAuth Client Integration (`SecureOAuthClientProvider`)
- Wraps or subclasses `OAuthClientProvider` with `OAuthRedirectGuard`.
- Validates all discovery URLs and redirects pre-flight before sending network requests.
- Emits security audit events (`oauth_redirect_intercepted`) on attempted bypasses.
- Preserves full OAuth 2.1 conformance (PKCE, RFC 8707 resource parameters, scopes)
  when communicating with trusted authorization servers.

## Acceptance Criteria

1. **Reproduction Proof**: Controlled test reproduces the unconstrained SDK behavior
   targeting an untrusted authorization server.
2. **Pre-Flight Fail-Closed Blocking**: Malicious `resource_metadata` or unauthorized
   issuers are intercepted before network calls to attacker infrastructure occur.
3. **Open Redirect Defense**: Cross-domain redirects on authorization or token endpoints
   are trapped and blocked.
4. **Clean Legitimate Flow**: Legitimate MCP OAuth 2.1 discovery and tool execution
   against approved authorization servers pass without error.
5. **Full Regression Suite**: Passes all Phase 27–33 tests with zero regressions.

