# Phase 6 — MCP-007 OAuth 2.1 real-client security

## Enforced property

When OAuth protected-resource mode is enabled, EvilGum's public `/mcp` URL is
the exact OAuth resource and token audience. EvilGum publishes RFC 9728
metadata at the well-known URL derived from that resource, advertises exactly
one authorization-server issuer that its verifier accepts, and builds bearer
challenges from configured public URLs rather than untrusted Host headers.

Every MCP request requires a bearer token in the Authorization header. Query
tokens are ignored. Tokens must have a valid signature, expiration, issuer and
exact resource audience. Missing or invalid tokens receive a 401 discovery
challenge. Missing base or tool scopes receive a 403 `insufficient_scope`
challenge containing all scopes required for the current operation. Tool scope
names are disclosed only after tenant/tool RBAC authorizes the caller. OAuth
authentication and scope boundaries remain enforced in incident off mode.

Static issuer keys remain supported. A configured HTTPS JWKS endpoint supports
rotation with a bounded set cache and no indefinite per-key cache. Redirects,
credentials, queries and fragments are refused in the configured JWKS URL.

## Real-client flow

The official MCP Python SDK 1.26.0 is exercised against the actual EvilGum ASGI
application and an isolated synthetic authorization server. The test completes:

1. 401 protected-resource discovery;
2. authorization-server metadata discovery;
3. exact redirect dynamic registration;
4. S256 PKCE authorization with the EvilGum resource indicator;
5. token exchange with the same redirect, verifier and resource;
6. exact issuer/audience bearer validation;
7. a second authorization round for the union of base and tool scopes; and
8. one permitted MCP tool call without forwarding the bearer token upstream.

The synthetic authorization server is test infrastructure. EvilGum remains a
resource server and does not mint customer access tokens or collect consent.
Client ID Metadata Documents, authorization UI and stakeholder identity remain
the responsibility of the selected authorization server/client deployment.

## Operator contract

Set all of the following together:

- `OAUTH_PROTECTED_RESOURCE_ENABLED=true`
- `OAUTH_RESOURCE_URI=https://gateway.example/mcp`
- `OAUTH_AUTHORIZATION_SERVERS=https://issuer.example/`
- `OAUTH_SCOPES_SUPPORTED` and non-empty `OAUTH_BASE_SCOPES`
- `OAUTH_TOOL_SCOPES_JSON` for operations requiring step-up authorization
- `GATEWAY_JWT_AUDIENCE` exactly equal to `OAUTH_RESOURCE_URI`
- `GATEWAY_JWT_ISSUER` exactly equal to the single advertised issuer
- either `GATEWAY_JWT_PUBLIC_KEY` or a credential-free HTTPS
  `GATEWAY_JWT_JWKS_URL`, never both

Any inconsistent or unsafe combination fails startup.

## Verification

- Phase-specific tests: 25 passed.
- OAuth, identity, MCP transport and adapter boundary tests: 174 passed.
- Complete local regression: 408 passed, 119 warnings, 41.62 seconds.
- Isolated EvilGum staging: 408 passed, 4 warnings, 31.65 seconds.
  SSM command `0fc59475-1fc3-425a-b1dc-04a278ea66fd` verified the 88-file
  archive with SHA-256
  `0afa34f6a825b6cd83db1428abe859b2ad5bfe9b9751436932d2cf4c90553113`
  before executing it on `i-0cd9d294751160b6d`.
- KOMPLY `i-01bcf0ae42c1dad85` and Academy `i-030849a9d486619a0`:
  read-only before/after state, type, image, network, security group, volume and
  IAM profile comparison was identical; both remained running.

No production deployment was performed.

Normative references: [MCP 2026-07-28 authorization](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/authorization/index.mdx), [RFC 9728 protected-resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html), [RFC 8707 resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html), and [RFC 7636 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html).
