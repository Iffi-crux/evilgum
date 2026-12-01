# Phase 36 local verification — 7 November 2026

Command prefix: `.phase01-venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase36_deployment_defaults.py --tb=short | 6 passed, 1 warning, 0.49s |
| tests/test_phase27_revocation.py tests/test_phase28_independent_effects.py tests/test_phase29_adversarial_eval.py tests/test_phase30_shadow_agents.py tests/test_phase31_bypass_guard.py tests/test_phase32_containment_timing.py tests/test_phase33_oauth_redirect.py tests/test_phase34_workflow_approval.py tests/test_phase35_schema_compatibility.py tests/test_phase36_deployment_defaults.py --tb=short | 81 passed, 1 warning, 5.84s |

Both commands exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- **Deployment Defaults Validator (`interceptor/deployment_defaults.py::DeploymentDefaultsValidator`)**:
  - `audit_port_bindings`: Flags and rejects wildcard bindings (`0.0.0.0`, `::`, or unqualified port specifications like `4000:4000`), enforcing explicit `127.0.0.1` or private host interface bindings.
  - `audit_credentials`: Scans environment and configuration for known sample passwords (`admin`, `password`, `changeme`, `example_admin_password`) and placeholder/weak secrets (< 32 characters or banned tokens), failing closed at boot with `InsecureCredentialError`.
  - `audit_compose_manifest`: Inspects entire Docker Compose manifests recursively across services, ports, and environment secrets, producing structured findings reports.
- **Session Secret Manager & Rotation Invalidation (`interceptor/deployment_defaults.py::SessionSecretManager`)**:
  - Manages versioned session signing keys backed by SQLite.
  - Signs tokens with version `ver`, tenant `tid`, session `sid`, and timestamps.
  - Core acceptance check verified: `rotate_secret(new_secret, invalidate_existing=True)` immediately marks prior secret versions as `REVOKED`.
  - Pre-rotation active session tokens strictly fail closed with `SessionExpiredByRotationError` (HTTP 401 equivalent).
  - Fresh session tokens signed with the rotated secret authenticate cleanly.
  - Banned or short secrets (< 32 characters) rejected during rotation.

## Incomplete acceptance gates

Multi-node container orchestration secret stores (e.g. HashiCorp Vault or Kubernetes external secrets operator live sync) remain dependent on external production infrastructure. Local Compose auditing and SQLite-backed secret versioning/rotation are verified. Earlier acceptance gaps remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.

