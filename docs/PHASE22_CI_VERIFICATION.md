# Phase 22 local verification — 3 November 2026

Used `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Result |
|---|---|
| tests/test_phase22_ci_adapter.py --tb=short | 27 passed, 1 warning, 3.65s |
| tests --tb=short | 1020 passed, 119 warnings, 77.23s |

No failures or skips. Existing dependency and negative-test warnings remain.
The suite selection excludes staging files outside tests.

## Evidence

- `interceptor/ci_adapter.py::validate_ci_scope/validate_ci_arguments` require
  exact target tuples and reject unknown fields and unsupported coordinate syntax.
- `interceptor/action_policy.py` validates CI bindings and applies those target
  restrictions after broad action grants. `interceptor/proxy.py` rejects missing
  runtime security for CI-bound tools.
- `CIAdapter.execute` verifies and durably reserves the signed intent, checks
  exact policy/action/resources/provider and dispatches the matching backend method.
- `tests/test_phase22_ci_adapter.py::test_exact_ci_scope_overrides_broad_grants`:
  12 target-substitution and injection-field cases.
- `test_adapter_replay_and_action_separation`: ten read/trigger, missing proof,
  wrong signer-authorized actor/action/provider/version, substitution, restart and
  timeout cases. Invalid/replayed calls produce no new synthetic provider effects.
- `test_ci_gateway_approval_and_scope`: five /mcp cases checking allowed dispatch,
  cross-project denial, runtime absence, missing approval and changed approval.

These are local synthetic backend tests and separate gateway HTTP tests, not a
complete gateway-to-real-CircleCI deployment. Backend credential scopes,
idempotency, immutable source/config binding, signed receipts, HTTP adapter and
staging remain outstanding. No evidence of fixing a specific upstream CircleCI
vulnerability is claimed. Broad Phase 22/NSEC-001 remains partial. No cloud,
Academy pipeline, KOMPLY, production, commit/push or public release changes.
