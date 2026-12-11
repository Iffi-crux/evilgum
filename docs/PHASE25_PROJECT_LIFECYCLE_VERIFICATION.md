# Phase 25 local verification — 3 November 2026

Used `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Final result |
|---|---|
| tests/test_phase25_project_lifecycle.py tests/test_phase24_project_trust.py --tb=short | 47 passed, 1 warning, 7.74s |
| tests --tb=short | 1091 passed, 119 warnings, 157.40s |

23 new Phase 25 cases, 24 existing Phase 24 cases. No final failures/skips.
An initial missing-state test exposed an unclosed SQLite handle on Windows;
both new context-managed connections now use ClosingConnection and the test passes.
Existing dependency/negative-test warnings remain.

## Evidence

- `interceptor/project_trust.py::load_project_config` validates signed bounded
  lifecycle fields and exact operator-supplied repository revision before committing.
- `ProjectTrustGuard.check` checks lease, revision file, original verified-byte
  fingerprints, upstream and read/write-only existing revision checkpoint.
- `configured_project_trust` enforces complete lifecycle configuration and the
  persistent activation marker; `interceptor/app.py` wires the guard into Deps.
- `interceptor/proxy.py` invokes the guard at request entry, before forwarding
  and readiness. Readiness wiring was included in the full regression run;
  the new focused HTTP tests exercise /mcp rather than a dedicated readiness case.
- `test_trust_changes_fail_closed`: 12 file, clock, revision, state and upstream cases.
- `test_invalid_signed_lifecycle_does_not_advance`: six rejected lease/revision
  candidates followed by reload of the previous checkpoint.
- `test_activation_cannot_be_disabled_and_renewal_requires_new_revision` checks
  disable rejection, same-revision lease substitution rejection, higher-revision
  renewal and rejection by the superseded guard.
- `test_gateway_rechecks_trust_before_dispatch`: four HTTP cases, including
  changing a file between entry and pre-dispatch checks, with upstream effect counts.

## Limits

Local files/SQLite and synthetic upstream only; no actual Git watcher or complete
worktree integrity measurement. Revision file maintenance is an operator duty.
No host-root tamper resistance, zero-downtime fleet rollout or cancellation of
already dispatched effects. Per-request file/database overhead and staging
TLS/storage/rollout verification remain pending. Broad Phase 25/NSEC-006 remains
partial; earlier gaps remain open. No cloud, KOMPLY, Academy, production,
commit/push or public release changes.
