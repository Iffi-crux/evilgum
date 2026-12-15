# Phase 11 — MCP-013 mandatory mediation before supported side effects

Scope: a request arriving at the supported GitHub Issues adapter may reach its
provider only with a valid, short-lived, one-use gateway proof for the exact
provider, tenant, agent, tool, action, arguments, resources and accepted policy.
The adapter holds public verification keys; it cannot mint gateway proofs.

This phase is started at the owner's 2026-10-28 request after further Phase 10
work. Phase 10 remains failed at quality acceptance. Starting independent
mediation work does not mark Phase 10 complete or relax its quality thresholds.

## Implementation and acceptance

1. Domain-separated Ed25519 gateway proofs, canonical bounded encoding, strict
   claims and maximum 60-second validity. Tenant-scoped pinned public keys.
2. Adapter reserves a proof in its durable coverage ledger before dispatch.
   Replay, wrong coordinates, outdated policy, invalid key, storage failure,
   and expiry in the worker queue reject before the provider is invoked.
3. Gateway startup can require asymmetric mediation explicitly. The shipped
   GitHub adapter factory requires public trust configuration; it no longer
   starts from the legacy shared HMAC secret. Legacy test/embedded constructors
   remain available but do not qualify for the mandatory profile.
4. Prove positive gateway-to-adapter-to-provider behavior, signed receipt
   reconciliation, deny paths, concurrency, ambiguous failure, and restart.
5. Run full local regression, then isolated staging regression and real HTTPS
   checks against a separate synthetic provider and adapter process. Assert
   provider effects independently and deny a direct unauthenticated API call.
6. Save command IDs, hashes, counts, outcomes, limitations and next dependencies.

## Boundaries

- Only EvilGum staging EC2 `i-0cd9d294751160b6d` in eu-north-1 is authorized.
  No other EC2 is inspected, accessed or modified during this work.
- No production deployments, customer credentials or customer data.
- This covers the supported mediated adapter path. It does not prevent an
  operator with direct GitHub credentials from calling GitHub, compromise of
  the adapter host/signing key, or execution in arbitrary external agents.
- Hosted customer enforcement also needs adapter-only provider credentials and
  network/identity restrictions appropriate to that deployment. The isolated
  test namespace is not evidence these exist in customer environments.
- A reserved proof stays consumed after an ambiguous failure. Reconcile the
  provider outcome before approving a fresh request; there is no automatic retry.
- Proof revocation is bounded by expiry (at most 60 seconds) unless an adapter
  restart removes a key/policy. Immediate cross-system revocation is a later phase.
