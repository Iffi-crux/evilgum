# Phase 36 — secure deployment defaults & session secret rotation (SELFHOSTED-011)

## Objective & Threat Model

Self-hosted deployments (such as simulator relays, MCP gateways, and local agent orchestrators)
frequently adopt permissive sample configurations published in example documentation
or Docker Compose templates (`SELFHOSTED-011`).

Typical vulnerabilities in sample deployment templates include:
1. **Permissive Network Interface Bindings**: Binding relay and management ports (e.g. `4000:4000`
   or `0.0.0.0:8000`) on all interfaces, exposing administrative interfaces directly to the public network
   instead of restricting them to `127.0.0.1` or internal private subnets.
2. **Hardcoded Sample Passwords & Secrets**: Using placeholder credentials (e.g. `ADMIN_PASSWORD=admin`,
   `changeme`, `tapflow_secret`, `password`) that attackers easily exploit if deployed unchanged.
3. **Unrotated Persistent Session Secrets**: Sign-in secrets mounted from persistent volumes
   without lifecycle management. When a secret is leaked or rotated, existing active sessions
   continue to be accepted because the system lacks versioned secret tracking and revocation epochs.

Phase 36 implements **pre-flight deployment validation and versioned session secret rotation**:
- Pre-flight audits of deployment defaults (port bindings, sample credentials, unencrypted HTTP).
- Fail-closed boot guards preventing deployment with default or weak secrets.
- Versioned session secret management with atomic rotation that invalidates all existing active sessions.

## Enforced Security Controls

### 1. Deployment Configuration Validator (`DeploymentDefaultsValidator`)
- **Port Binding Audits**: Detects wildcard bindings (`0.0.0.0`, `::`, or unqualified port strings like `"4000:4000"`).
  Enforces explicit localhost (`127.0.0.1`) or private host bindings for privileged endpoints.
- **Sample Credential Scans**: Detects banned placeholder passwords (`admin`, `password`, `changeme`,
  `admin123`, `root`, `example_admin_password`) and weak secrets (< 32 characters or known tokens).
  Fails closed at boot with `InsecureCredentialError`.
- **Protocol Checks**: Rejects plain HTTP for non-loopback endpoints unless explicitly overridden for test environments.
- **Docker Compose Auditing**: Recursively audits Compose YAML manifests, flagging exposed ports and environment secrets.

### 2. Versioned Session Secret Manager (`SessionSecretManager`)
- Stores versioned signing secrets and status in durable SQLite (`ACTIVE`, `REVOKED`, `RETIRED`).
- Signs session tokens embedded with secret version (`ver`), tenant (`tid`), session (`sid`), and timestamps.
- **Atomic Rotation & Invalidation (`rotate_secret`)**:
  - Rotating the session secret increments the version epoch and marks prior secret versions as `REVOKED`.
  - When verified, any session token issued under a revoked secret version fails closed with
    `SessionExpiredByRotationError`, preventing persistent session compromise.
  - New session tokens signed with the rotated secret authenticate cleanly.

## Acceptance Criteria

1. **Permissive Binding Detection**: Docker Compose port configurations binding to `0.0.0.0` or unqualified
   ports fail closed with `InsecureBindingError`.
2. **Sample Credential Rejection**: Deployment configurations with default/sample passwords (`admin`,
   `changeme`) or short secrets fail closed with `InsecureCredentialError`.
3. **Session Invalidation on Rotation**:
   - Active session tokens generated prior to rotation succeed before rotation.
   - Calling `rotate_secret(new_secret, invalidate_existing=True)` immediately invalidates existing tokens.
   - Verifying prior tokens raises `SessionExpiredByRotationError` (HTTP 401 equivalent).
   - Fresh session tokens generated after rotation succeed.
4. **Full Regression Suite**: Passes all Phase 27–36 tests with zero regressions.

