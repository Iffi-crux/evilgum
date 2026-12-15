"""Phase 31 tests: gateway bypass prevention and adapter-only credentials (ASK-019).

Verifies detection of hardcoded developer API keys, adapter-only credential isolation,
and fail-closed rejection of direct unmediated adapter calls.
"""
from __future__ import annotations

import json
import pytest
from types import SimpleNamespace

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.delegation import DelegationAuthority
from interceptor.outcomes import OutcomeLedger
from interceptor.runtime_security import RuntimeSecurity
from interceptor.coverage import GatewayAttestor, CoverageLedger
from interceptor.bypass_guard import (
    DirectKeyScanner,
    DirectKeyProhibitedError,
    AdapterCredentialStore,
    BypassEnforcer,
    AdapterBypassError,
)


@pytest.fixture
def env(tmp_path):
    attestor = GatewayAttestor(b"k" * 32, ttl_seconds=60)
    ledger = CoverageLedger(attestor, path=tmp_path / "coverage.db")
    audit_events = []
    enforcer = BypassEnforcer(attestor, ledger, audit=lambda ev: audit_events.append(ev))

    action_creds = {
        "issues.read": "ghp_secure_read_token_xxxxxxxxxxxxxxxxxx",
        "issues.write": "ghp_secure_write_token_yyyyyyyyyyyyyyyyy",
    }
    cred_store = AdapterCredentialStore(action_creds)

    policy = ActionPolicyEngine({
        "enabled": True,
        "version": "v1",
        "bindings": {
            "create_issue": {"static_action": "issues.write", "resources": {"repo": "repo"}},
        },
        "rules": [
            {"effect": "allow", "tenant": "acme", "agent": "agent-1", "tool": "create_issue", "actions": ["issues.write"], "resources": [{"repo": "*"}]}
        ],
    })

    sec = RuntimeSecurity(
        policy=policy,
        approvals=ApprovalStore(tmp_path / "appr.db"),
        delegations=DelegationAuthority(b"d" * 32),
        outcomes=OutcomeLedger(tmp_path / "outcomes.db"),
        provider="github-provider",
    )

    return SimpleNamespace(
        attestor=attestor,
        ledger=ledger,
        audit=audit_events,
        enforcer=enforcer,
        cred_store=cred_store,
        sec=sec,
    )


def test_direct_key_scanner_detection():
    # Detects GitHub PAT
    assert "github_pat" in DirectKeyScanner.scan_data("ghp_1234567890abcdefghijklmnopqrstuvwxyz")
    # Detects AWS Access Key
    assert "aws_access_key" in DirectKeyScanner.scan_data({"config": {"aws_key": "AKIA1234567890ABCDEF"}})
    # Detects OpenAI Secret Key
    assert "openai_api_key" in DirectKeyScanner.scan_data(["text", "sk-abcdefghijklmnopqrstuvwxyz1234567890"])

    with pytest.raises(DirectKeyProhibitedError, match="Direct provider credential detected"):
        DirectKeyScanner.enforce_no_direct_keys({"api_token": "ghp_1234567890abcdefghijklmnopqrstuvwxyz"})


def test_runtime_security_blocks_direct_keys(env):
    """Tool call containing a hardcoded API key is rejected fail-closed before dispatch."""
    principal = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s1", issued_at=1000)
    elem = {
        "params": {
            "name": "create_issue",
            "arguments": {
                "repo": "evilgum/core",
                "custom_auth": "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
            },
        }
    }
    with pytest.raises(DirectKeyProhibitedError):
        env.sec.before_dispatch(principal, elem, {}, [])


def test_adapter_credential_isolation(env):
    """AdapterCredentialStore scopes tokens per action and never leaks them via representation."""
    store = env.cred_store
    assert store.get_credential("issues.read").startswith("ghp_secure_read")
    assert store.get_credential("issues.write").startswith("ghp_secure_write")
    with pytest.raises(ValueError, match="no credential configured for action 'admin.delete'"):
        store.get_credential("admin.delete")

    # String representation redacts raw credentials
    assert "ghp_secure" not in repr(store)
    assert "[REDACTED]" in repr(store)
    assert "[REDACTED]" in str(store)


def test_attempted_direct_bypass_rejected(env):
    """Direct adapter invocation without gateway attestation fails 403 and records BYPASSED."""
    with pytest.raises(AdapterBypassError, match="Direct unmediated call rejected"):
        env.enforcer.enforce_call(
            provider="github-provider",
            tenant="acme",
            agent="agent-1",
            tool="create_issue",
            action="issues.write",
            resources={"repo": "my-repo"},
            arguments={"repo": "my-repo"},
            attestation=None,  # Direct bypass attempt
        )

    # Recorded BYPASSED observation in CoverageLedger
    events = env.ledger.events
    assert len(events) == 1
    assert events[0]["coverage"] == "BYPASSED"
    assert events[0]["reason"] == "provider call carried no gateway attestation"

    # Emitted high-severity audit alert
    assert any(
        a.get("outcome") == "gateway_bypass_attempt" and a.get("severity") == "CRITICAL"
        for a in env.audit
    )


def test_forged_or_expired_attestation_rejected(env):
    """Invalid or replayed attestation is rejected fail-closed."""
    with pytest.raises(AdapterBypassError, match="Attestation rejected"):
        env.enforcer.enforce_call(
            provider="github-provider",
            tenant="acme",
            agent="agent-1",
            tool="create_issue",
            action="issues.write",
            resources={"repo": "my-repo"},
            arguments={"repo": "my-repo"},
            attestation="invalid.token.signature",
        )

    assert env.ledger.events[0]["coverage"] == "INVALID_ATTESTATION"


def test_valid_mediated_attestation_accepted(env):
    """Valid signed attestation from gateway passes cleanly and records PROTECTED."""
    resources = {"repo": "my-repo"}
    arguments = {"repo": "my-repo"}
    marker = env.attestor.issue(
        tenant="acme",
        agent="agent-1",
        tool="create_issue",
        action="issues.write",
        resources=resources,
        policy_version="v1",
        provider="github-provider",
        arguments=arguments,
    )

    intent = env.enforcer.enforce_call(
        provider="github-provider",
        tenant="acme",
        agent="agent-1",
        tool="create_issue",
        action="issues.write",
        resources=resources,
        arguments=arguments,
        attestation=marker,
    )

    assert intent.tenant == "acme"
    assert intent.action == "issues.write"
    assert env.ledger.events[0]["coverage"] == "PROTECTED"


def test_tenant_isolation_in_attestation(env):
    """Attestation issued for tenant-a fails when presented for tenant-b."""
    marker = env.attestor.issue(
        tenant="tenant-a",
        agent="agent-1",
        tool="create_issue",
        action="issues.write",
        resources={"repo": "r"},
        policy_version="v1",
        provider="github-provider",
        arguments={"repo": "r"},
    )

    with pytest.raises(AdapterBypassError):
        env.enforcer.enforce_call(
            provider="github-provider",
            tenant="tenant-b",  # Foreign tenant
            agent="agent-1",
            tool="create_issue",
            action="issues.write",
            resources={"repo": "r"},
            arguments={"repo": "r"},
            attestation=marker,
        )

    assert env.ledger.events[0]["coverage"] == "MISMATCH"

