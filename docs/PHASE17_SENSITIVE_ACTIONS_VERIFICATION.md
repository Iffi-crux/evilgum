# Phase 17 local increment evidence — 2 November 2026

Executed with `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`:

| Selection | Result |
|---|---|
| tests/test_phase17_sensitive_actions.py --tb=short | 25 passed, 1 warning, 3.04s |
| tests --tb=short | 879 passed, 119 warnings, 68.58s |

No failures or skips in either selection. Existing dependency deprecations,
Pydantic annotation warning and intentional weak-key negative-test warnings
remain. This is the `tests` suite, not unrestricted collection of staging files.

## Traceable boundary

- `interceptor/action_policy.py`: validates per-binding sensitive_data configuration.
- `interceptor/sensitive_actions.py`: validate_sensitive_policy and classify_arguments;
  nested JSON keys/values, Unicode normalization, 64 KiB cap, category-only result.
- `interceptor/proxy.py`: refuses sensitive bindings when runtime security is missing.
- `interceptor/runtime_security.py`: before_dispatch classifies before intent/signing;
  hard block cannot be overridden by approval; matching approval-mode requests use
  ApprovalStore.consume_with_evidence. Call graph records effective approval_required.
- `tests/test_phase17_sensitive_actions.py`: HTTP /mcp tests count mock upstream effects;
  cover hard block, valid/missing/altered/foreign/revoked/expired approvals, store reload,
  runtime absence, audit failure, timeout/replay and normal calls. Audit assertions
  verify the tested address and approval token are absent from collected events.

## Limits

These are local gateway-integrated tests with a synthetic provider, not real
GitHub, real staging storage/TLS or independent customer verification. The
classifier detects only configured email and US-SSN textual patterns; it does
not establish general PII recall or resistance to encodings/obfuscation.
Human approval uses the existing admin API; no new review inbox is delivered.
Phase 17 as a whole is still partial. No AWS, KOMPLY, Academy or production
services/configuration were accessed or changed. No commit, push or release.
