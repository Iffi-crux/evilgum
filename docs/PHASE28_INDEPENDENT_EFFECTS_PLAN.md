# Phase 28 — independent effect verification and reconciliation (ASK-006)

## Objective & Boundary

A gateway log or adapter block status alone does not prove that a downstream
destination prevented a side effect. Phase 28 establishes independent destination
state inspection across allowed, denied, and timed-out actions.

An independent effect oracle queries the authoritative destination through an
out-of-band read channel, bypassing the gateway's dispatch path and the adapter's
cached statements, to verify whether the downstream state matches the intent.

## Reconciliation Model

`EffectReconciler` evaluates the persisted intent in `OutcomeLedger` against
both the provider receipt (if available) and the oracle's direct destination inspection:

1. **Allowed Write (`VERIFIED_EFFECT`)**:
   - Gateway authorized the intent.
   - Adapter produced a valid signed Ed25519 receipt (`COMPLETED`).
   - Oracle observes the exact committed state at the authoritative destination.
   - Outcome transitions to `COMPLETED`.

2. **Denied Write (`VERIFIED_PREVENTED`)**:
   - Gateway denied or aborted the intent (missing approval, policy block, revocation).
   - No valid completion receipt exists.
   - Oracle verifies the destination state is unchanged (zero effects).
   - Confirms the block prevented the side effect.

3. **Timed-Out Write Reconciliation**:
   - Ambiguous outcome (state `UNKNOWN` due to network drop or upstream timeout).
   - **Committed Path (`RESOLVED_TIMEOUT_COMMITTED`)**: Oracle independently finds the
     destination side effect was successfully committed. Reconciles intent to `COMPLETED`.
   - **Aborted Path (`RESOLVED_TIMEOUT_ABORTED`)**: Oracle confirms no side effect was
     committed. Reconciles intent to `REJECTED` or `ROLLED_BACK`.

4. **Divergence Detection (`DIVERGENT_EFFECT`)**:
   - Detects critical discrepancies:
     - Gateway recorded a block, but destination executed the effect (bypass detection).
     - Adapter returned a `COMPLETED` receipt, but destination state is absent (phantom receipt).
   - Emits a high-severity security audit alert.

## Acceptance Criteria

- Oracle inspects actual provider destination state after allowed, denied, and timed-out writes.
- Detects receipt/destination divergence and unauthorized bypass attempts.
- Reconciled outcomes persist in `OutcomeLedger` with complete tamper-evident audit evidence.

