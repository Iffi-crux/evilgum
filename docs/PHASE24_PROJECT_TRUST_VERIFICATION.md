# Phase 24 local evidence — 3 November 2026

Used `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Result |
|---|---|
| tests/test_phase24_project_trust.py --tb=short | 24 passed, 1 warning, 3.89s |
| tests --tb=short | 1068 passed, 119 warnings, 96.40s |

No failures/skips. Existing dependency and negative-test warnings remain.

## Evidence mapping

- `interceptor/project_trust.py::load_project_config`: strict bounded duplicate-free
  JSON, workspace and manifest identity, remote-only schema, exact operator URL
  allowlist, upstream equality, pinned signature and durable monotonic revision.
- `configured_project_trust`: complete opt-in environment validation.
- `interceptor/app.py::build_production_app`: invokes admission immediately after
  data-directory creation and before initializing gateway dependencies.
- `tests/test_phase24_project_trust.py::test_untrusted_candidates_rejected_without_advancing_revision`:
  22 malicious/invalid candidate cases; every rejection followed by successful
  reload of the original revision, proving failed candidates don't advance state.
- `test_durable_rollback_and_revision_substitution`: lower revisions and changed
  same-revision bytes rejected; higher revision accepted through recreated verifiers.
- `test_application_configuration_gate`: startup helper accepts complete settings
  and rejects partial settings, false-required with supplied settings, and missing
  fields. Empty settings retain opt-in legacy behavior.

Tests use temporary files and SQLite; no commands are executed from configurations.
No production startup rehearsal with real Redis/IdP, real desktop-client import,
repository lifecycle hook or staging TLS acceptance was performed. No runtime
expiry/change revalidation yet; those belong to Phase 25. Full NSEC-005 remains
partial. Earlier gates remain open. No cloud, KOMPLY, Academy, production,
commit/push or public release changes.
