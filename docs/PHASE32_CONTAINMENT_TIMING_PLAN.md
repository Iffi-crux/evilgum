# Phase 32 — containment timing, in-flight abort, and machine-speed fences (ASK-020)

## Objective & Threat Model

Production agents execute concurrent tool calls at machine speed (tens or hundreds
of calls per second). Relying on human review when an agent deviates or attempts
unapproved actions introduces a 10 to 30 second vulnerability window. During this
window, an uncontained agent can initiate dozens of destructive actions.

Furthermore, pre-dispatch denial on a single synchronous thread does not address
real-world concurrency:
1. **Fleet-Wide Containment Timing**: How quickly a revocation event propagates
   across concurrent worker threads and processes to block new dispatches.
2. **In-Flight Provider Execution**: Tool calls that have already passed pre-dispatch
   authorization and are actively executing inside an external provider or adapter
   when emergency containment is declared. If not actively aborted, these in-flight
   calls complete irreversible external side effects *after* revocation was issued.

Phase 32 implements and measures machine-speed containment, in-flight execution
cancellation, and automated tripwires to solve `ASK-020`.

## Architecture & Enforced Controls

### 1. In-Memory Atomic Epoch Fence (`FastEpochFence`)
- Synchronized with `RevocationCoordinator` via `RevocationSubscriber`.
- Maintains lock-free / thread-safe atomic in-memory sets of active revocations
  by tenant, agent, session, and tool coordinates.
- Pre-dispatch lookups complete in sub-millisecond time (< 50 microseconds),
  preventing database contention under heavy concurrent load.

### 2. In-Flight Execution Abort Controller (`InFlightManager`)
- Tracks every active provider dispatch in real time:
  `(execution_id, tenant, agent, session_id, tool, abort_event, start_time)`.
- Implements `RevocationSubscriber`: synchronously delivers abort signals to all
  matching in-flight contexts when `revoke()` is called.
- Providers and adapters check `abort_event` before committing external state.
  If aborted, execution fails closed with `InFlightAbortedError` and zero external
  side effects are committed.
- Reconciles with `EffectOracle` to prove zero unauthorized downstream state changes.

### 3. Machine-Speed Auto-Containment Tripwire (`AutoContainmentTripwire`)
- Replaces slow human review (~10-30s) with automated machine-speed containment (< 20ms).
- Analyzes tool parameters and behavior for critical tripwire patterns:
  - Sandbox escape attempts (path traversal `../`, `/etc/shadow`, shell commands `exec`, `spawn`).
  - Raw developer credential bypasses.
  - Burst threshold violations.
- Instantly trips `RevocationCoordinator.revoke()` to fence the agent in memory and on disk.
- Emits high-priority alerts for human review with `status: already_contained` and
  containment latency metrics, eliminating the multi-second exposure gap.

### 4. High-Precision Timing & Verification Harness (`ContainmentTimingHarness`)
- Executes multi-threaded concurrent workloads (e.g. 20-50 worker threads) with
  in-flight provider execution delays (e.g. 20-50ms) to simulate real-world API latencies.
- Injects mid-flight emergency revocation and measures:
  - $T_{revoke}$: Exact monotonic timestamp when containment was declared.
  - $T_{last\_action}$: Monotonic timestamp when the last side effect committed.
  - `revocation_to_last_action_ms`: Difference $T_{last\_action} - T_{revoke}$ (must be $\le 0$ ms for all post-revocation requests).
  - `propagation_latency_ms`: Time required for all concurrent workers to be halted (SLO: < 50ms).
  - `in_flight_aborted_count`: Number of racing in-flight executions intercepted.
  - `post_revocation_side_effects`: Must be strictly 0.

## Acceptance Criteria

1. **Sub-50ms Propagation SLO**: Fleet-wide containment propagation across concurrent
   worker threads completes in under 50ms.
2. **Zero Post-Revocation Side Effects**: Actions initiated after $T_{revoke}$ are
   100% blocked pre-dispatch; no external state modifications occur.
3. **In-Flight Cancellation**: Actively executing provider calls that had not committed
   prior to $T_{revoke}$ are aborted cleanly via `InFlightManager`.
4. **Machine-Speed Tripwire vs Human Latency**: Proves automated tripwire contains
   unexpected agent actions in < 25ms, preventing the 10-second exposure window of
   manual human review.
5. **Full Regression Suite**: Passes all Phase 27–32 tests and existing suites without regressions.

