# Phase 28 local verification — 7 November 2026

Command prefix: `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase28_independent_effects.py --tb=short | 10 passed, 1 warning, 0.52s |
| tests/test_phase27_revocation.py tests/test_phase28_independent_effects.py --tb=short | 22 passed, 1 warning, 1.92s |

Both commands exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- `interceptor/independent_effects.py::EffectReconciler` inspects destination provider
  state through out-of-band `EffectOracle` implementations, reconciling ambiguous
  intents and verifying side-effect prevention.
- Allowed write verification: verifies intent coordinates, valid Ed25519 signed
  receipt, and destination committed record (`VERIFIED_EFFECT`).
- Denied write verification: proves zero destination effect when gateway blocks
  an unauthorized intent (`VERIFIED_PREVENTED`).
- Timed-out write reconciliation: resolves ambiguous `UNKNOWN` intents by inspecting
  destination state directly:
  - writes committed at destination safely transition to `COMPLETED` (`RESOLVED_TIMEOUT_COMMITTED`);
  - uncommitted writes safely transition to `REJECTED` (`RESOLVED_TIMEOUT_ABORTED`).
- Critical divergence detection:
  - gateway-blocked actions that appear at destination trigger `DIVERGENT_EFFECT`
    and generate high-severity divergence audit alerts (bypass detection);
  - signed `COMPLETED` receipts lacking destination records trigger `DIVERGENT_EFFECT`
    (phantom receipt detection).
- RuntimeSecurity integration: `RuntimeSecurity.reconcile_with_oracle` connects
  gateway dispatch and receipt reconciliation directly to the oracle engine.
- SQLite and in-memory oracle reference implementations provide durable destination
  inspection and tenant-isolated filtering.

## Incomplete acceptance gates

Tests use in-memory and SQLite-backed provider fixtures rather than live external
third-party SaaS APIs (e.g. GitHub production API, enterprise vendor ERP). Live
rate-limiting, network partitions, and dedicated Linux staging verification remain
pending; ASK-006 is partial for unconfigured live SaaS targets. Earlier acceptance
gaps (including Phase 10 detector quality) remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.

