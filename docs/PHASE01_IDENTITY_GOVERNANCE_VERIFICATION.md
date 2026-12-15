# Phase 1 — central identity governance

## Enforced property

For every supported MCP request, EvilGum verifies an IdP-issued identity,
derives its tenant from signed claims, checks the tenant-scoped lifecycle store,
and refuses forwarding when the identity is disabled or lifecycle storage is
unavailable. Client credentials and arbitrary headers are never forwarded to
the provider. Offboarding also invalidates existing approvals and delegations.

## Implemented

- Durable tenant/agent lifecycle state in the existing encrypted-volume SQLite
  security database.
- Immediate offboarding before initialization, discovery, ping or tool calls.
- Tenant-scoped operator endpoints for offboarding and reinstatement, protected
  by the IdP-proven `mcp.admin` scope and mandatory audit-before-mutation.
- Restart-safe revocation and fresh-token requirement after reinstatement.
- Fail-closed behavior when lifecycle storage is unavailable.
- Revocation of an offboarded agent's outstanding approvals and delegations.
- Adapter boundary continues to strip caller authorization and arbitrary secret
  headers before provider dispatch.

## Local evidence

- Focused identity/runtime suite: **33 passed**.
- Complete EvilGum regression suite: **352 passed**, 119 warnings, 56.92 seconds.
- Tests include 100 distinct identities across five tenants, restart recovery,
  cross-tenant same-name isolation, store failure, old-token rejection and
  proof that denied requests create no provider call.

## Staging evidence

Dedicated EvilGum staging instance `i-0cd9d294751160b6d` passed **352 tests**
with 4 warnings in 27.74 seconds. SSM command
`ad09b866-0fcb-40ed-875b-e59179022c84` completed successfully. Read-only
before/after snapshots for the protected KOMPLY and Academy instances matched.

Status: **complete for EvilGum's supported gateway boundary**. No KOMPLY,
Academy or EvilGum production instance was changed.
