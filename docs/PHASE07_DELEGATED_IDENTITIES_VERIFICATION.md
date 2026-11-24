# Phase 7 — MCP-008 delegated identities

## Enforced property

An authenticated agent may exchange only a registered EvilGum delegation that
is bound to its exact tenant, subject and session. The resulting child token is
bound to the named child subject and session, cannot contain capabilities that
the parent lacks, cannot outlive the parent and cannot exceed eight hops.

Verification walks every registered hop from the root to the leaf. Revoking a
token or offboarding any actor in the chain invalidates all descendants before
provider dispatch. A child remains subject to its own JWT identity, RBAC,
OAuth scopes, exact action/resource policy and other gateway controls. The
delegation token and caller access token are never forwarded upstream.

The exchange endpoint is `POST /security/delegations/exchange`. It requires:

- a normal validated identity token carrying the configured
  `GATEWAY_DELEGATION_SCOPE` (default `mcp.delegate`);
- the current actor's registered token in `X-EvilGum-Delegation`;
- a child subject, child session, non-empty capability subset and bounded TTL;
- available runtime security and durable audit storage.

Responses carrying a child token are marked `no-store`. Audit records contain
the tenant, current actor, child actor, parent delegation ID and a capability
digest, never either credential or raw capability names.

## Lineage evidence

Protected tool dispatch records the complete ordered actor chain in the signed
call graph. Each hop contains its delegation ID, parent ID, subject, depth and
digests of its session and capabilities. Call-graph verification rejects a
missing, discontinuous or mismatched actor chain.

These tokens are gateway-local capability tokens. They are not OAuth access
tokens, and EvilGum does not become an authorization server. Cross-domain OAuth
delegation may be supplied by the deployment authorization server using a
standard such as RFC 8693; EvilGum still enforces its resource-server audience,
scope and identity checks.

## Verification

- Phase-specific tests: 15 passed.
- Delegation/runtime/call-graph compatibility tests: 56 passed.
- Complete local regression: 423 passed, 119 warnings, 36.51 seconds.
- Isolated EvilGum staging: 423 passed, 4 warnings, 33.05 seconds.
  SSM command `88706cbb-5fa1-4012-909c-9075b280f9b5` verified the 89-file
  archive with SHA-256
  `db16b6cbe550a3a2da2b82401b6093307f889a2f3c006e3fc010eaed35f615d2`
  before executing it on `i-0cd9d294751160b6d`.
- KOMPLY `i-01bcf0ae42c1dad85` and Academy `i-030849a9d486619a0`:
  read-only before/after state, type, image, network, security group, volume and
  IAM profile comparison was identical; both remained running.

No production deployment was performed. A production authorization server's
OAuth token-exchange/consent behavior and a real third-party provider remain
external acceptance checks.

Normative references: [RFC 8693 OAuth token exchange](https://www.rfc-editor.org/rfc/rfc8693.html),
[RFC 9700 OAuth security BCP](https://www.rfc-editor.org/rfc/rfc9700.html), and
[MCP 2026-07-28 authorization](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/authorization/index.mdx).
