# Phase 20 local verification — 2 November 2026

Used `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Result |
|---|---|
| tests/test_phase20_approval_recovery.py --tb=short | 32 passed, 1 warning, 4.37s |
| tests --tb=short | 977 passed, 119 warnings, 86.39s |

No failures/skips. Existing dependency and intentional negative-test warnings
remain. Unrestricted collection of staging files is not part of this result.

## Implementation and evidence

- `interceptor/approvals.py::ApprovalStore.status`: tenant-filtered advisory
  status without token/hash/arguments. `recover`: BEGIN IMMEDIATE, exact grant
  checks, original expiry, containment checks and token-hash replacement.
- `consume_with_evidence`: reads clock after the database write lock, closing
  the stale timestamp window. `issue`: strictly integer TTL validation.
- `interceptor/runtime_admin.py::approval_status/recover_approval`: admin-scoped
  endpoints with current action-policy revalidation, mandatory pre-mutation audit,
  no-cache responses and controlled storage-error responses.
- `tests/test_phase20_approval_recovery.py::test_durable_recovery_never_revives_or_extends`:
  11 reload/recovery cases, including changed coordinates and lifecycle failures.
- `test_recovery_and_consumption_race`: 12 races using separate store instances
  sharing one SQLite database; either old-token consumption wins or rotation wins,
  never both. Successful recovery still permits only one subsequent use.
- `test_expiry_checked_after_write_lock`: advances the clock while opening the
  connection to ensure a token expired during acquisition is rejected.
- `test_invalid_store_ttl`: six invalid duration values.
- `test_operator_recovery_api`: 12 authentication, tenant, policy, audit, storage,
  lifecycle and input cases. Tests also check token exclusion from audit/status.
- `test_recovered_approval_through_gateway`: operator HTTP recovery, store reopen,
  old-token denial, one provider dispatch using the replacement, and replay denial.

## Limitations

Tests are local ASGI requests, synthetic upstream and SQLite reload/concurrency,
not process-kill power-loss simulation, multi-server failover or staging proof.
The known approval ID is required. Operator inboxes/notifications, automatic HA,
clock rollback protection and old-backup resurrection controls are not delivered.
Broad Phase 20/GOV-010 remains partial. Earlier phase gaps remain open.
No cloud, KOMPLY, Academy, production, commit, push or release changes.
