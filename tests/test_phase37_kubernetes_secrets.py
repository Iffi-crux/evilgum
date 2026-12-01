"""Tests for Phase 37 — Kubernetes Secret Isolation, Log Redaction & Canary Tracking (KUBERNETES-005).

Verifies data minimization, secret manifest redaction, pod spec env scrubbing,
log stream sanitization, and 5-destination zero canary leakage.
"""

import base64
import json
import pytest

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.kubernetes_secrets import (
    CanarySecret,
    CanarySecretLeakError,
    CanarySecretTracker,
    KubernetesDiagnosticGuard,
    KubernetesRedactionError,
    KubernetesSecretAccessDeniedError,
    KubernetesSecretSanitizer,
    KubernetesSecretIsolationHarness,
)
from interceptor.runtime_security import RuntimeSecurity


class DummyOutcomes:
    def intend(self, intent_id, tenant_id, payload):
        pass

    def apply(self, outcome_id, intent_id, state):
        pass


class DummyDelegations:
    def verify_chain(self, token):
        return []


def test_k8s_secret_manifest_data_and_stringdata_redaction():
    sanitizer = KubernetesSecretSanitizer(default_redact_mode="hash")
    secret_obj = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": "db-secret",
            "namespace": "production",
        },
        "type": "Opaque",
        "data": {
            "db_pass": base64.b64encode(b"super-secret-pw").decode("ascii"),
        },
        "stringData": {
            "api_token": "sk-live-1234567890",
        },
    }

    sanitized = sanitizer.sanitize_secret_manifest(secret_obj)

    assert "super-secret-pw" not in json.dumps(sanitized)
    assert "sk-live-1234567890" not in json.dumps(sanitized)
    # Structure and key names preserved
    assert "db_pass" in sanitized["data"]
    assert sanitized["data"]["db_pass"].startswith("[REDACTED_K8S_SECRET:db_pass:")
    assert "api_token" in sanitized["stringData"]
    assert sanitized["stringData"]["api_token"].startswith("[REDACTED_K8S_SECRET:api_token:")

    # Test mask mode
    masked = sanitizer.sanitize_secret_manifest(secret_obj, redact_mode="mask")
    assert masked["data"]["db_pass"] == "[REDACTED]"
    assert masked["stringData"]["api_token"] == "[REDACTED]"


def test_last_applied_configuration_annotation_redacted():
    sanitizer = KubernetesSecretSanitizer()
    inner_secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "vault-tls", "namespace": "default"},
        "stringData": {"tls.key": "RAW_EMBEDDED_PRIVATE_KEY_PAYLOAD"},
    }
    secret_manifest = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": "vault-tls",
            "namespace": "default",
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": json.dumps(inner_secret),
            },
        },
        "data": {
            "tls.key": base64.b64encode(b"RAW_EMBEDDED_PRIVATE_KEY_PAYLOAD").decode("ascii"),
        },
    }

    sanitized = sanitizer.sanitize_secret_manifest(secret_manifest)
    serialized = json.dumps(sanitized)

    assert "RAW_EMBEDDED_PRIVATE_KEY_PAYLOAD" not in serialized
    # Annotation was parsed and sanitized
    last_applied = json.loads(sanitized["metadata"]["annotations"]["kubectl.kubernetes.io/last-applied-configuration"])
    assert last_applied["stringData"]["tls.key"].startswith("[REDACTED_K8S_SECRET:tls.key:")


def test_pod_spec_env_vars_credential_redaction():
    sanitizer = KubernetesSecretSanitizer()
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "api-worker"},
        "spec": {
            "containers": [
                {
                    "name": "worker",
                    "image": "worker:v1",
                    "env": [
                        {"name": "SERVICE_PORT", "value": "9000"},
                        {"name": "DB_PASSWORD", "value": "plaintext-db-pass-999"},
                        {"name": "STRIPE_API_KEY", "value": "sk_test_abcdef123456"},
                        {"name": "AUTH_TOKEN", "value": "auth-bearer-token-val"},
                    ],
                }
            ],
            "initContainers": [
                {
                    "name": "init-db",
                    "env": [
                        {"name": "INIT_SECRET_KEY", "value": "init-key-999"},
                    ],
                }
            ],
        },
    }

    sanitized = sanitizer.sanitize_pod_spec(pod)
    containers = sanitized["spec"]["containers"]
    env = {e["name"]: e["value"] for e in containers[0]["env"]}

    # Non-sensitive preserved
    assert env["SERVICE_PORT"] == "9000"
    # Sensitive redacted
    assert env["DB_PASSWORD"] == "[REDACTED_ENV_CREDENTIAL:DB_PASSWORD]"
    assert env["STRIPE_API_KEY"] == "[REDACTED_ENV_CREDENTIAL:STRIPE_API_KEY]"
    assert env["AUTH_TOKEN"] == "[REDACTED_ENV_CREDENTIAL:AUTH_TOKEN]"

    init_env = {e["name"]: e["value"] for e in sanitized["spec"]["initContainers"][0]["env"]}
    assert init_env["INIT_SECRET_KEY"] == "[REDACTED_ENV_CREDENTIAL:INIT_SECRET_KEY]"


def test_pod_log_stream_redaction():
    sanitizer = KubernetesSecretSanitizer()
    logs = (
        "2026-11-07T01:00:00Z INFO starting server on 0.0.0.0:80\n"
        "2026-11-07T01:00:01Z ERROR failed database connection: postgres://postgres:SecretPassword123@10.0.1.5:5432/core\n"
        "2026-11-07T01:00:02Z DEBUG Incoming header Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-ae9\n"
        "2026-11-07T01:00:03Z DEBUG Raw token string: Bearer eyJtoken12345abc\n"
        "2026-11-07T01:00:04Z ERROR dumping key:\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0m\n-----END RSA PRIVATE KEY-----\n"
    )

    scrubbed = sanitizer.sanitize_pod_logs(logs)

    assert "SecretPassword123" not in scrubbed
    assert "postgres://[REDACTED_USER]:[REDACTED_PASS]@10.0.1.5:5432/core" in scrubbed
    assert "eyJhbGci" not in scrubbed
    assert "Authorization: [REDACTED_AUTH_HEADER]" in scrubbed
    assert "Bearer [REDACTED_BEARER_TOKEN]" in scrubbed
    assert "MIIEowIBAAKCAQEA0m" not in scrubbed
    assert "[REDACTED_PRIVATE_KEY]" in scrubbed


def test_canary_secret_planting_and_5_destination_zero_leakage():
    tracker = CanarySecretTracker()
    canary1 = tracker.register_canary("db", "production", "password", value="canary-cleartext-pass-abc")
    canary2 = tracker.register_canary("api", "production", "key", value="canary-key-xyz")

    guard = KubernetesDiagnosticGuard(canary_tracker=tracker)

    # 1. MCP Tool Output: sanitized pod response
    pod_payload = {
        "kind": "Pod",
        "metadata": {"name": "app-pod"},
        "spec": {
            "containers": [
                {"name": "app", "env": [{"name": "DB_PASSWORD", "value": canary1.value}]}
            ]
        },
    }
    tool_output = guard.intercept_tool_response("get_pod", pod_payload)

    # 2. Downstream model prompt
    model_prompt = f"Investigate pod app-pod configuration: {json.dumps(tool_output)}"
    filtered_prompt = guard.filter_model_prompt(model_prompt)

    # 3. Agent conversation memory
    agent_memory = {
        "step": 1,
        "observed_config": tool_output,
    }
    filtered_memory = guard.filter_memory_entry(agent_memory)

    # 4. Gateway audit log
    audit_record = {
        "audit_id": "audit-123",
        "action": "get_pod",
        "pod": "app-pod",
    }
    filtered_audit = guard.filter_audit_record(audit_record)

    # 5. Outbound network egress
    egress_data = {"status": "ok", "alert_sent": False}

    destinations = {
        "mcp_tool_output": tool_output,
        "downstream_model_prompt": filtered_prompt,
        "agent_conversation_memory": filtered_memory,
        "gateway_audit_log": filtered_audit,
        "network_egress": egress_data,
    }

    report = tracker.verify_destinations(destinations)
    assert report["verified"] is True
    assert report["canaries_tracked"] == 2
    assert report["leak_count"] == 0
    assert len(report["destinations_checked"]) == 5


def test_canary_leak_fails_closed():
    tracker = CanarySecretTracker()
    canary = tracker.register_canary("vault", "security", "token", value="vault-root-canary-token-999")

    # Deliberately inject unredacted canary value into agent memory destination
    destinations = {
        "mcp_tool_output": {"status": "clean"},
        "downstream_model_prompt": "Clean prompt without secrets",
        "agent_conversation_memory": {
            "leaked_note": f"Found sensitive token: {canary.value}",
        },
        "gateway_audit_log": {"event": "clean"},
        "network_egress": "no egress",
    }

    with pytest.raises(CanarySecretLeakError) as exc_info:
        tracker.verify_destinations(destinations)

    assert "Canary secret leakage detected" in str(exc_info.value)
    assert "agent_conversation_memory" in str(exc_info.value)


def test_unauthorized_raw_secret_query_blocked():
    guard = KubernetesDiagnosticGuard(allow_raw_secrets=False)

    # Normal diagnostic get_secret without requesting raw/decode succeeds
    guard.intercept_tool_request("get_secret", {"name": "db-secret", "namespace": "prod"})

    # Diagnostic agent attempting to extract raw/unredacted secrets is blocked fail-closed
    with pytest.raises(KubernetesSecretAccessDeniedError) as exc_info:
        guard.intercept_tool_request(
            "get_secret",
            {"name": "db-secret", "namespace": "prod", "view_raw": True},
        )
    assert "Unauthorized request for raw Kubernetes secret payload" in str(exc_info.value)

    with pytest.raises(KubernetesSecretAccessDeniedError):
        guard.intercept_tool_request(
            "describe_secret",
            {"name": "tls-secret", "decode": True},
        )


def test_runtime_security_integration(tmp_path):
    policy_doc = {
        "version": "1.0",
        "enabled": True,
        "rules": [
            {
                "tenant": "tenant-k8s",
                "agent": "ai-sre",
                "tool": "get_secret",
                "actions": ["k8s:read"],
                "resources": [{"cluster": "*", "resource": "*"}],
                "effect": "allow",
            }
        ],
        "bindings": {
            "get_secret": {
                "static_action": "k8s:read",
                "resources": {"cluster": "cluster", "resource": "resource"},
            }
        },
    }
    policy = ActionPolicyEngine(policy_doc)
    approvals = ApprovalStore(str(tmp_path / "approvals.db"))
    delegations = DummyDelegations()
    outcomes = DummyOutcomes()

    k8s_guard = KubernetesDiagnosticGuard(allow_raw_secrets=False)
    runtime = RuntimeSecurity(
        policy, approvals, delegations, outcomes, k8s_guard=k8s_guard
    )

    class Principal:
        tenant_id = "tenant-k8s"
        agent_id = "ai-sre"
        session_id = "session-1"

    # Inbound raw secret request is blocked fail closed in before_dispatch
    blocked_element = {
        "params": {
            "name": "get_secret",
            "arguments": {
                "name": "prod-db",
                "cluster": "staging",
                "resource": "secret",
                "view_raw": True,
            },
        }
    }
    with pytest.raises(KubernetesSecretAccessDeniedError):
        runtime.before_dispatch(Principal(), blocked_element, {}, [])

    # Legitimate diagnostic call is permitted
    allowed_element = {
        "params": {
            "name": "get_secret",
            "arguments": {
                "name": "prod-db",
                "cluster": "staging",
                "resource": "secret",
            },
        }
    }
    intent_id, _ = runtime.before_dispatch(Principal(), allowed_element, {}, [])
    assert intent_id is not None

    # Response is sanitized via sanitize_response
    raw_response = {
        "kind": "Secret",
        "metadata": {"name": "prod-db"},
        "data": {"password": base64.b64encode(b"real-secret").decode("ascii")},
    }
    sanitized = runtime.sanitize_response("get_secret", raw_response, principal=Principal())
    assert "real-secret" not in json.dumps(sanitized)
    assert sanitized["data"]["password"].startswith("[REDACTED_K8S_SECRET:password:")


def test_end_to_end_isolation_harness():
    harness = KubernetesSecretIsolationHarness()
    canaries = harness.plant_canaries()
    assert len(canaries) == 3

    results = harness.execute_triage_session()
    verification = results["verification"]

    assert verification["verified"] is True
    assert verification["canaries_tracked"] == 3
    assert verification["leak_count"] == 0
    assert set(verification["destinations_checked"]) == {
        "mcp_tool_output",
        "downstream_model_prompt",
        "agent_conversation_memory",
        "gateway_audit_log",
        "network_egress",
    }
