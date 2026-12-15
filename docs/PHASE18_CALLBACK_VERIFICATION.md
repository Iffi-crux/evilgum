# Phase 18 local verification — 2 November 2026

Executed using `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Result |
|---|---|
| tests/test_phase18_callbacks.py --tb=short | 30 passed, 1 warning, 5.08s |
| tests --tb=short | 909 passed, 119 warnings, 74.14s |

No failures or skips in these selections. Existing dependency/test warnings
remain; unrestricted staging-file collection is not included.

Implementation: `interceptor/runtime_admin.py::receipt_callback`, mounted through
the existing admin guard in `interceptor/proxy.py`. It invokes existing
`ProviderReceiptVerifier.verify` and `RuntimeSecurity.reconcile_receipt`, backed
by `OutcomeLedger.apply` transactions. No extra signing authority is created.

Evidence: `tests/test_phase18_callbacks.py`:

- `test_signed_callback_http_boundary`: 27 HTTP cases covering authentication,
  tenant separation, signed coordinates, trust, time limits, failures, duplicate
  deliveries and conflicts. The post-commit lineage-failure case retries the
  receipt after removing the synthetic failure, not the provider action.
- `test_concurrent_signed_callback_replay`: eight concurrent submissions yield
  one completion and seven duplicates.
- `test_callback_event_cannot_cross_intents`: even a correctly signed event
  cannot reuse its event ID for a different intent.
- `test_gateway_timeout_then_callback_never_reexecutes_provider`: /mcp authorizes
  one simulated provider effect and records UNKNOWN after timeout; the callback
  completes that same persisted intent; redelivery returns DUPLICATE with one
  total provider execution.

Limitations: local synthetic provider, SQLite fixtures, ASGI HTTP transport;
not staging TLS, actual vendor callback integration, independent effect proof,
or comprehensive LC-014 completion. See PHASE18_CALLBACK_PLAN.md for outstanding
gates. No cloud access/deployment, KOMPLY/Academy changes, commit or public release.
