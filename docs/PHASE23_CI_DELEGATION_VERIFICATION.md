# Phase 23 local evidence — 3 November 2026

Used `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Result |
|---|---|
| tests/test_phase23_ci_delegation.py --tb=short | 24 passed, 1 warning, 5.62s |
| tests --tb=short | 1044 passed, 119 warnings, 148.94s |

No failures/skips in final runs; existing dependency/negative-test warnings remain.

## Implementation and test mapping

- `interceptor/ci_adapter.py::ci_delegation_capability` binds provider, tool,
  action and complete exact CI target using a canonical domain-prefixed digest.
- `interceptor/action_policy.py::_validate` requires CI scope, explicit delegation
  and integer lifetime 1..300 when ci_delegation_max_ttl is configured.
- `interceptor/runtime_security.py::before_dispatch` requires that exact capability
  on the verified leaf and enforces ancestor lifetime and future-issuance checks
  before approval consumption, signed intent creation or dispatch.
- `tests/test_phase23_ci_delegation.py::test_invalid_ci_delegation_lifetime`:
  six invalid configuration cases.
- `test_ci_delegation_gateway_boundary`: 17 HTTP /mcp cases covering success,
  missing/action-only/substituted capabilities, long/expired/future chains,
  revoked/offboarded ancestors, session/tenant mismatch, durable reload, required
  approval and independent child grants. Allowed cases also verify approval replay
  produces no second provider effect and raw delegation tokens stay out of audit.
- `test_ci_attenuation_cannot_expand_target_and_inherits_expiry`: attempted target
  expansion and actor impersonation rejected; child inherits parent expiry cap.

## Limits

Local ASGI and synthetic upstream; authenticated exchange is exercised through
the existing authority method rather than a real CI identity provider. No CircleCI
credential delegation or live orchestrator workflow. The adapter trusts signed
gateway intent; no new post-issuance online revocation check. Mutable ref strings
are not commit/config hashes. Real-provider integration, staging TLS/storage and
revocation timing remain open. Broad Phase 23/NSEC-002 is partial. Earlier gaps
remain open. No cloud, KOMPLY, Academy, production, commit/push or release changes.
