# Phase 26 local verification — 3 November 2026

Command prefix: `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase26_engagement_scope.py --tb=short | 34 passed, 1 warning, 1.43s |
| tests --tb=short | 1125 passed, 119 warnings, 89.87s |

Both commands exited 0. No failures or skips reported. Warnings include existing
dependency deprecations, an SDK settings warning and negative-test weak keys.

## Traceable evidence

- `interceptor/engagement_scope.py::validate_scope` validates bounded manifests;
  `target` accepts canonical literal IPs and integer ports only.
- `enforce_scope` checks exact tenant, engagement, target and active window.
- `interceptor/action_policy.py::ActionPolicyEngine` validates bindings and
  applies engagement restrictions even after wildcard grants match.
- `interceptor/proxy.py` requires runtime security for scoped bindings.
- `ScopedTestAdapter.execute` verifies signed mediation, reauthorizes the action,
  reserves the intent and rechecks the window immediately before its backend.
- `test_scope_narrows_wildcard_grants`: 13 malformed or out-of-scope arguments.
- `test_invalid_scope_manifest`: six invalid manifest cases.
- `test_signed_scoped_adapter`: nine cases covering permitted execution,
  early/expired windows, tenant mismatch, modification, absent proof, replay,
  expiry during reservation and an uncertain backend timeout.
- `test_scope_gateway_boundary`: six HTTP cases with synthetic upstream effect
  counts: permitted, expired, changed target, foreign scope, absent runtime and
  missing approval. These exercise the gateway, not a deployed scanner adapter.

## Incomplete acceptance gates

The adapter uses a synthetic backend. No scanner service, actual target effects,
gateway-to-scanner transport, signed scanner receipts, independent reconciliation,
long-running scan cancellation or fleet containment has been verified. The timeout
test observes one attempted effect and a propagated error; it does not prove the
external outcome or reconciliation. Staging TLS and persistent deployment tests
remain pending. Broad RTS-004 remains partial, and earlier acceptance gaps,
including Phase 10 detector quality, remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.
