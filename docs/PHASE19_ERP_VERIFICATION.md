# Phase 19 local evidence — 2 November 2026

Commands used `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Result |
|---|---|
| tests/test_phase19_erp_workflow.py --tb=short | 36 passed, 1 warning, 2.61s |
| tests --tb=short | 945 passed, 119 warnings, 136.41s |

No skips or failures in final runs. Existing dependency/negative-test warnings
remain. An initial concurrency test failed because it shared a thread-bound
SQLite ledger connection; corrected the fixture to use a separate mediation
ledger per worker, matching the supported ownership model. No broad thread
safety claim is made.

## Evidence mapping

- `interceptor/action_policy.py::ActionPolicyEngine._validate/authorize` validates
  transaction configuration and applies transaction constraints before allow.
- `interceptor/proxy.py::_authorize_element` denies transaction-bound tools when
  runtime security is unavailable.
- `interceptor/erp_workflow.py::validate_transaction` enforces exact fields,
  integer amount/version, company/currency and permitted state-transition pair.
- `ERPWorkflowAdapter.execute` verifies and reserves a signed intent, rechecks
  exact tenant/agent/action/resource grants, invokes a conditional backend and
  checks returned coordinates. Backend credentials and vendor implementation
  are not supplied by this increment.
- `tests/test_phase19_erp_workflow.py::test_transaction_policy_denies_even_with_broad_grant`:
  11 malformed/forbidden argument cases.
- `test_invalid_transaction_policy`: six configuration rejection cases.
- `test_signed_adapter_and_atomic_state`: 12 cases including wrong proofs,
  stored-state conflict, changed amount, replay after reload, timeout after
  effect, and concurrent distinct intents. A test-only SQLite backend checks
  persisted record values in a single conditional UPDATE; one concurrent
  transition succeeds and the other cannot change the stale record.
- `test_transaction_constraints_on_gateway`: seven /mcp cases with provider
  effect counting; checks gateway constraints, approval binding and fail-closed
  runtime absence. This is a synthetic upstream, separate from adapter tests.

## Open gates

Real ERP backend/HTTP connector, durable provider idempotency, real ERP atomic
transaction semantics, end-to-end gateway-to-ERP TLS, signed receipts, staging,
credential isolation and customer validation remain unverified/unimplemented.
Do not present these tests as SAP/Odoo integration or a fully solved SYS-010
research record. See PHASE19_ERP_PLAN.md. No AWS, production, KOMPLY or Academy
access or changes. No commit, push or release.
