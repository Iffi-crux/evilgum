"""Phase 36 tests: Secure deployment defaults & versioned session secret rotation (SELFHOSTED-011).

Validates:
1. Permissive port binding detection (0.0.0.0 / unqualified ports).
2. Sample and default credential audit (admin, changeme, weak secrets).
3. Docker Compose manifest auditing.
4. Session token signing and HMAC verification.
5. Atomic session secret rotation strictly invalidating pre-rotation active sessions.
6. Rejection of weak or placeholder rotation secrets.
"""
import pytest
from interceptor.deployment_defaults import (
    DeploymentDefaultsValidator,
    InsecureBindingError,
    InsecureCredentialError,
    InvalidSessionSecretError,
    SessionExpiredByRotationError,
    SessionSecretManager,
)


def test_audit_permissive_port_bindings():
    # Permissive wildcard bindings must fail closed
    with pytest.raises(InsecureBindingError, match="all interfaces"):
        DeploymentDefaultsValidator.audit_port_bindings(["4000:4000"], service_name="relay")

    with pytest.raises(InsecureBindingError, match="all interfaces"):
        DeploymentDefaultsValidator.audit_port_bindings(["0.0.0.0:8080:8080"], service_name="gateway")

    with pytest.raises(InsecureBindingError, match="all interfaces"):
        DeploymentDefaultsValidator.audit_port_bindings(["8000"], service_name="api")

    # Secure explicit host binding passes
    findings = DeploymentDefaultsValidator.audit_port_bindings(
        ["127.0.0.1:4000:4000", "10.0.0.5:8080:8080"],
        service_name="relay",
        fail_closed=True,
    )
    assert len(findings) == 0


def test_audit_sample_and_weak_credentials():
    # Sample passwords must fail closed
    with pytest.raises(InsecureCredentialError, match="sample/default password"):
        DeploymentDefaultsValidator.audit_credentials({"ADMIN_PASSWORD": "admin"})

    with pytest.raises(InsecureCredentialError, match="sample/default password"):
        DeploymentDefaultsValidator.audit_credentials({"SERVICE_PASSWORD": "changeme"})

    # Short or banned secrets must fail closed
    with pytest.raises(InsecureCredentialError, match="placeholder secret"):
        DeploymentDefaultsValidator.audit_credentials({"GATEWAY_JWT_SECRET": "tapflow_secret"})

    with pytest.raises(InsecureCredentialError, match="shorter than 32 chars"):
        DeploymentDefaultsValidator.audit_credentials({"SESSION_SECRET": "short_secret_123"})

    # Strong random credentials pass
    findings = DeploymentDefaultsValidator.audit_credentials({
        "ADMIN_PASSWORD": "CorrectHorseBatteryStaple2026!#",
        "SESSION_SECRET": "s" * 32,
    })
    assert len(findings) == 0


def test_audit_docker_compose_manifest():
    insecure_compose = {
        "version": "3.8",
        "services": {
            "relay": {
                "image": "relay:latest",
                "ports": ["4000:4000"],  # Permissive!
                "environment": {
                    "ADMIN_PASSWORD": "example_admin_password",  # Sample password!
                    "SESSION_SECRET": "tapflow_secret",  # Placeholder secret!
                }
            }
        }
    }

    # Fail-closed boot check
    with pytest.raises(InsecureBindingError):
        DeploymentDefaultsValidator.audit_compose_manifest(insecure_compose, fail_closed=True)

    # Informational audit mode returns structured findings
    report = DeploymentDefaultsValidator.audit_compose_manifest(insecure_compose, fail_closed=False)
    assert report["compliant"] is False
    assert report["findings_count"] == 3

    # Secure production compose definition passes
    secure_compose = {
        "version": "3.8",
        "services": {
            "mcp-gateway": {
                "image": "evilgum:prod",
                "ports": ["127.0.0.1:8080:8080"],
                "environment": {
                    "ADMIN_PASSWORD": "ProductionAdminPassword2026!Complex",
                    "GATEWAY_JWT_SECRET": "p" * 32,
                }
            }
        }
    }
    secure_report = DeploymentDefaultsValidator.audit_compose_manifest(secure_compose, fail_closed=True)
    assert secure_report["compliant"] is True
    assert secure_report["findings_count"] == 0


def test_session_secret_signing_and_verification(tmp_path):
    secret = "a" * 32
    mgr = SessionSecretManager(path=tmp_path / "sessions.db", initial_secret=secret)

    assert mgr.current_version == 1

    token = mgr.sign_session("session-abc", tenant_id="tenant-1", agent_id="agent-1", ttl_seconds=600)
    claims = mgr.verify_session(token)

    assert claims["sid"] == "session-abc"
    assert claims["tid"] == "tenant-1"
    assert claims["sub"] == "agent-1"
    assert claims["ver"] == 1

    # Tampered signature fails
    tampered = token[:-4] + "xxxx"
    with pytest.raises(InvalidSessionSecretError):
        mgr.verify_session(tampered)


def test_session_secret_rotation_invalidates_existing_sessions(tmp_path):
    """Core acceptance check: Proves that rotating the session secret invalidates existing active sessions."""
    secret_v1 = "v1_initial_secure_secret_key_123456"
    secret_v2 = "v2_rotated_secure_secret_key_654321"

    mgr = SessionSecretManager(path=tmp_path / "sessions.db", initial_secret=secret_v1)
    audit_events = []

    # 1. Issue active session tokens under version 1
    t1 = mgr.sign_session("sess-1", tenant_id="tenant-corp", agent_id="agent-a")
    t2 = mgr.sign_session("sess-2", tenant_id="tenant-corp", agent_id="agent-b")

    # Both tokens verify successfully prior to rotation
    assert mgr.verify_session(t1)["sid"] == "sess-1"
    assert mgr.verify_session(t2)["sid"] == "sess-2"

    # 2. Perform atomic rotation with invalidation
    new_ver = mgr.rotate_secret(secret_v2, invalidate_existing=True, audit=audit_events.append)
    assert new_ver == 2
    assert mgr.current_version == 2
    assert len(audit_events) == 1
    assert audit_events[0]["outcome"] == "session_secret_rotated"
    assert audit_events[0]["new_version"] == 2

    # 3. Existing session tokens are now strictly invalidated!
    with pytest.raises(SessionExpiredByRotationError, match="revoked by rotation"):
        mgr.verify_session(t1)

    with pytest.raises(SessionExpiredByRotationError, match="revoked by rotation"):
        mgr.verify_session(t2)

    # 4. Fresh tokens issued under version 2 succeed
    t3 = mgr.sign_session("sess-3", tenant_id="tenant-corp", agent_id="agent-c")
    c3 = mgr.verify_session(t3)
    assert c3["sid"] == "sess-3"
    assert c3["ver"] == 2

    # Version lifecycle listing
    versions = mgr.list_versions()
    assert len(versions) == 2
    assert versions[0]["version"] == 1 and versions[0]["status"] == "REVOKED"
    assert versions[1]["version"] == 2 and versions[1]["status"] == "ACTIVE"


def test_session_secret_banned_secret_rejection(tmp_path):
    with pytest.raises(InsecureCredentialError, match="placeholder"):
        SessionSecretManager(path=tmp_path / "sessions.db", initial_secret="tapflow_secret")

    mgr = SessionSecretManager(path=tmp_path / "sessions.db", initial_secret="valid_initial_secret_123456789012345")
    with pytest.raises(InsecureCredentialError, match="placeholder"):
        mgr.rotate_secret("changeme")

