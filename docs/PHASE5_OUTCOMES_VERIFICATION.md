# Phase 5 verification — provider outcome reconciliation

Status: connected to the opt-in gateway runtime with provider-pinned Ed25519 receipt verification and synthetic end-to-end tests. Real provider integrations and webhook delivery are not connected. See LOCAL_RUNTIME_VERIFICATION.md for the exact contract and boundaries.

The durable outcome ledger separates gateway intent from provider acceptance, completion, rejection, rollback, and unknown state. Provider event IDs are idempotent, impossible state transitions are rejected, receipts are retained, and timed-out intent is marked unknown rather than incorrectly reported as blocked or failed. Late provider evidence can resolve unknown state.

Local acceptance covers normal success, timeout after a possible side effect, late signed reconciliation, duplicate events, conflicting event reuse, rollback, orphan events, impossible transitions, forged/expired receipts, coordinate mismatch, unknown signing keys, and post-dispatch storage failure. A receipt authenticates the configured provider's statement; it is not independent observation of the provider's underlying system.
