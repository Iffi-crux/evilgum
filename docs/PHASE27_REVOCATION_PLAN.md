# Phase 27 — cross-system revocation propagation (BTS-001)

## Objective & Taxonomy

Unify emergency containment across tenant, agent, session, and tool boundaries
so that revoking an identity terminates downstream authority immediately,
preventing fast sequences of tool calls across multiple provider grants.

Revocations accept four exact target types:
- `tenant`: complete emergency shutdown of all agents, sessions, and tools for a tenant.
- `agent`: revocation of a specific agent identity, its sessions, delegations, and pending approvals.
- `session`: revocation of a specific session ID, invalidating child delegations and in-flight session requests.
- `tool`: containment of a specific tool or downstream adapter for a tenant or agent.

Timestamps are integer UTC epochs. Identifiers must be non-empty strings (1..128 chars).

## Propagation Semantics

RevocationCoordinator manages durable SQLite state and broadcasts across subsystems:

1. **Identity Lifecycle**:
   - `tenant` / `agent`: Marks the agent disabled in `IdentityRegistry` and advances `token_not_before`.
2. **Delegation Authority**:
   - `agent`: Advances `subject_revoked_at` in `DelegationAuthority`.
   - `session`: Records `session_revoked` so any delegation chain referencing the session fails verification.
   - `tenant`: Rejects all descendant tokens for that tenant.
3. **Approval Store**:
   - Records emergency revocation in `ApprovalStore` for `tenant`, `agent`, `session`, or `tool`.
   - Aborts pending approvals and denies subsequent `consume_with_evidence` and `recover` calls.
4. **Adapter & Provider Grants**:
   - Registered adapters implement `RevocationSubscriber.on_revocation(event)`.
   - Cached provider tokens, session credentials, and in-flight channels are purged immediately.
5. **Gateway Dispatch Boundary**:
   - `RuntimeSecurity.before_dispatch` evaluates `RevocationCoordinator.check_revocation` before action authorization and intent reservation.
   - Any matching active revocation raises `emergency revocation active` fail-closed.
6. **Fleet Epoch**:
   - Advances monotonic fleet epoch counter for distributed synchronization.

## Verification & Acceptance Gate

- Verify unified propagation when an agent holding multiple simultaneous grants
  (gateway session, delegation token, approval grant, and adapter credentials) is revoked.
- Measure last possible action: exactly 0 actions permitted post-revocation.
- Full local regression suite must pass.

