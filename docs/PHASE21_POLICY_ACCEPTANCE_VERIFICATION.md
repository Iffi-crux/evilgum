# Phase 21 local evidence — 2 November 2026

Used `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Result |
|---|---|
| tests/test_phase21_policy_acceptance.py tests/test_signed_policy_and_transport.py --tb=short | 25 passed, 1 warning, 2.62s |
| tests --tb=short | 993 passed, 119 warnings, 79.17s |

16 newly added Phase 21 test cases; nine existing focused signature/transport
checks. No final failures/skips. Existing dependency/negative-test warnings
remain. This is the tests directory, not staging-file collection.

## Traceable evidence

- `interceptor/policy_acceptance.py::evaluate_policy`: exact fields, case limits,
  unique IDs, explicit boolean expectations and required allow/deny examples.
  No test code executes and mismatch errors exclude supplied argument data.
- `interceptor/signed_policy.py::load_signed_policy`: authenticate first using
  an ephemeral verifier, evaluate signed cases against the parsed artifact,
  then commit through the existing transactional SupplyChainVerifier checkpoint.
- `interceptor/app.py`: validates ACTION_POLICY_ACCEPTANCE_REQUIRED and requires
  mandatory signatures when true; forwards that flag into the signed loader.
- `tests/test_phase21_policy_acceptance.py::test_failed_candidate_does_not_advance_checkpoint`:
  13 malformed/failing/forged/tampered candidates, each followed by successful
  reload of the original signed revision.
- `test_signed_forward_rollback_and_revision_reuse`: downgrade and same-version
  changed bytes rejected; previous rules accepted under a new higher revision.
- `test_legacy_opt_in_and_present_cases_never_ignored`: legacy compatibility is
  explicit, while declared test cases cannot be silently ignored.
- `test_accepted_signed_bytes_control_gateway_dispatch`: loaded policy applied
  to /mcp; denied request has no synthetic upstream effect, allowed request has one.

## Outstanding gates

Local file/SQLite and ASGI evidence only. No fleet activation, health promotion,
canary controller, real TLS staging, or operational rollback drill. The acceptance
cases test the action-policy engine, not every gateway layer. A checkpoint means
policy acceptance rather than service readiness; a later startup failure may
require forward rollback. Startup-flag removal by a trusted operator is not
prevented by this increment. Broad Phase 21/GOV-013 remains partial. Earlier
gaps remain open. No cloud, KOMPLY, Academy, production, commit/push or release.
