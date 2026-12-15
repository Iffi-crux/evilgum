"""Phase 28 tests: independent effect verification and reconciliation (ASK-006).

Verifies authoritative destination provider inspection across allowed, denied,
and timed-out writes, proving that side effects are independently verified and
divergences (bypass or phantom receipts) are detected.
"""
from __future__ import annotations

import base64
import json
import pytest
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from interceptor.outcomes import OutcomeLedger
from interceptor.provider_receipts import (
    DOMAIN,
    ProviderReceiptVerifier,
    canonical_receipt,
)
from interceptor.independent_effects import (
    EffectReconciler,
    InMemoryEffectOracle,
)


@pytest.fixture
def keys():
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_b64 = base64.b64encode(pub.public_bytes_raw()).decode()
    return priv, pub, pub_b64


@pytest.fixture
def env(tmp_path, keys):
    priv, pub, _ = keys
    clock_val = [1000]
    verifier = ProviderReceiptVerifier(
        {("github-provider", "key-1"): pub}, clock=lambda: clock_val[0]
    )
    ledger = OutcomeLedger(tmp_path / "outcomes.db", clock=lambda: clock_val[0])
    audit_events = []
    reconciler = EffectReconciler(
        outcomes=ledger,
        receipt_verifier=verifier,
        audit=lambda ev: audit_events.append(ev),
        clock=lambda: clock_val[0],
    )
    oracle = InMemoryEffectOracle(clock=lambda: clock_val[0])
    reconciler.register_oracle("github-provider", oracle)
    return SimpleNamespace(
        ledger=ledger,
        reconciler=reconciler,
        oracle=oracle,
        audit=audit_events,
        clock=clock_val,
    )


def make_signed_receipt(priv, key_id, payload):
    sig = priv.sign(DOMAIN + canonical_receipt(payload))
    envelope = {
        "key_id": key_id,
        "payload": payload,
        "signature": base64.urlsafe_b64encode(sig).decode(),
    }
    return base64.urlsafe_b64encode(canonical_receipt(envelope)).decode()


def test_allowed_write_verified_effect(env, keys):
    priv, _, _ = keys
    coords = {
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "arguments": {"owner": "org", "repo": "repo", "title": "Fix bug"},
    }
    intent_id = "intent-1"
    env.ledger.intend(intent_id, "acme", json.dumps(coords, sort_keys=True))

    # Commit effect at destination
    env.oracle.record_commit("issue-42", "acme", {"owner": "org", "repo": "repo", "title": "Fix bug"})

    receipt_payload = {
        "version": 1,
        "event_id": "event-1",
        "intent_id": intent_id,
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "state": "COMPLETED",
        "issued_at": 1000,
        "expires_at": 1100,
    }
    receipt = make_signed_receipt(priv, "key-1", receipt_payload)

    result = env.reconciler.reconcile_intent(intent_id, receipt=receipt)
    assert result.status == "VERIFIED_EFFECT"
    assert result.observed is True
    assert result.detail["destination_id"] == "issue-42"
    assert env.ledger.get(intent_id)["state"] == "COMPLETED"


def test_denied_write_verified_prevented(env):
    coords = {
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "arguments": {"owner": "org", "repo": "repo", "title": "Unauthorized"},
    }
    intent_id = "intent-denied-1"
    env.ledger.intend(intent_id, "acme", json.dumps(coords, sort_keys=True))
    # Gateway blocked before dispatch
    env.ledger.apply("block-evt-1", intent_id, "REJECTED", detail="policy_blocked")

    result = env.reconciler.reconcile_intent(intent_id)
    assert result.status == "VERIFIED_PREVENTED"
    assert result.observed is False
    assert env.ledger.get(intent_id)["state"] == "REJECTED"


def test_timeout_resolved_committed(env):
    coords = {
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "arguments": {"owner": "org", "repo": "repo", "title": "Timeout write"},
    }
    intent_id = "intent-timeout-1"
    env.ledger.intend(intent_id, "acme", json.dumps(coords, sort_keys=True))
    # Timed out during dispatch: state is UNKNOWN, no receipt returned
    env.ledger.apply("evt-to-1", intent_id, "UNKNOWN", detail="gateway_timeout")

    # Authoritative destination DID commit the record!
    env.oracle.record_commit("issue-99", "acme", {"owner": "org", "repo": "repo", "title": "Timeout write"})

    result = env.reconciler.reconcile_intent(intent_id)
    assert result.status == "RESOLVED_TIMEOUT_COMMITTED"
    assert result.observed is True
    assert env.ledger.get(intent_id)["state"] == "COMPLETED"


def test_timeout_resolved_aborted(env):
    coords = {
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "arguments": {"owner": "org", "repo": "repo", "title": "Aborted write"},
    }
    intent_id = "intent-timeout-2"
    env.ledger.intend(intent_id, "acme", json.dumps(coords, sort_keys=True))
    env.ledger.apply("evt-to-2", intent_id, "UNKNOWN", detail="gateway_timeout")

    # Authoritative destination has NO record
    result = env.reconciler.reconcile_intent(intent_id)
    assert result.status == "RESOLVED_TIMEOUT_ABORTED"
    assert result.observed is False
    assert env.ledger.get(intent_id)["state"] == "REJECTED"


def test_divergence_blocked_but_committed(env):
    """Critical detection: Gateway blocked action, but side-effect appeared at destination!"""
    coords = {
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "arguments": {"owner": "org", "repo": "repo", "title": "Bypass write"},
    }
    intent_id = "intent-leak-1"
    env.ledger.intend(intent_id, "acme", json.dumps(coords, sort_keys=True))
    env.ledger.apply("evt-blk-1", intent_id, "REJECTED", detail="policy_blocked")

    # Destination committed the side effect anyway!
    env.oracle.record_commit("issue-leak", "acme", {"owner": "org", "repo": "repo", "title": "Bypass write"})

    result = env.reconciler.reconcile_intent(intent_id)
    assert result.status == "DIVERGENT_EFFECT"
    assert result.observed is True
    # Audit recorded high-severity divergence alert
    assert any(
        a.get("outcome") == "effect_divergence_alert" and a.get("intent_id") == intent_id
        for a in env.audit
    )


def test_divergence_phantom_receipt(env, keys):
    """Critical detection: Adapter claimed COMPLETED with signed receipt, but destination is empty!"""
    priv, _, _ = keys
    coords = {
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "arguments": {"owner": "org", "repo": "repo", "title": "Ghost issue"},
    }
    intent_id = "intent-ghost-1"
    env.ledger.intend(intent_id, "acme", json.dumps(coords, sort_keys=True))

    receipt_payload = {
        "version": 1,
        "event_id": "event-ghost",
        "intent_id": intent_id,
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "state": "COMPLETED",
        "issued_at": 1000,
        "expires_at": 1100,
    }
    receipt = make_signed_receipt(priv, "key-1", receipt_payload)

    # Oracle has NO commit recorded
    result = env.reconciler.reconcile_intent(intent_id, receipt=receipt)
    assert result.status == "DIVERGENT_EFFECT"
    assert result.observed is False
    assert any(
        a.get("outcome") == "effect_divergence_alert" and a.get("intent_id") == intent_id
        for a in env.audit
    )


def test_unregistered_provider_fails_closed(env):
    coords = {
        "provider": "unknown-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "some_tool",
        "action": "some.act",
        "arguments": {},
    }
    intent_id = "intent-unknown-provider"
    env.ledger.intend(intent_id, "acme", json.dumps(coords))

    with pytest.raises(ValueError, match="no effect oracle registered"):
        env.reconciler.reconcile_intent(intent_id)


def test_tenant_isolation_in_oracle(env):
    coords = {
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "github_create_issue",
        "action": "issues.create",
        "arguments": {"owner": "org", "repo": "repo", "title": "Tenant isolated"},
    }
    intent_id = "intent-tenant-iso"
    env.ledger.intend(intent_id, "acme", json.dumps(coords))
    env.ledger.apply("evt-iso-1", intent_id, "UNKNOWN")

    # Record commit under a foreign tenant!
    env.oracle.record_commit(
        "issue-foreign", "foreign-tenant", {"owner": "org", "repo": "repo", "title": "Tenant isolated"}
    )

    # Acme's inspection must observe False
    result = env.reconciler.reconcile_intent(intent_id)
    assert result.status == "RESOLVED_TIMEOUT_ABORTED"
    assert result.observed is False


def test_sqlite_effect_oracle(tmp_path):
    import sqlite3
    from interceptor.independent_effects import SQLiteEffectOracle

    db_path = tmp_path / "destination.db"
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE issues(id INTEGER PRIMARY KEY, tenant TEXT, title TEXT)")
        db.execute("INSERT INTO issues(tenant, title) VALUES('acme', 'Database issue')")

    oracle = SQLiteEffectOracle(db_path, "issues", "title")
    res_found = oracle.inspect_effect("acme", {"arguments": {"title": "Database issue"}})
    assert res_found["observed"] is True
    assert res_found["destination_id"] == "1"

    res_missing = oracle.inspect_effect("acme", {"arguments": {"title": "Non-existent"}})
    assert res_missing["observed"] is False


def test_runtime_security_oracle_integration(env, keys):
    priv, _, _ = keys
    from interceptor.action_policy import ActionPolicyEngine
    from interceptor.approvals import ApprovalStore
    from interceptor.delegation import DelegationAuthority
    from interceptor.runtime_security import RuntimeSecurity

    pol = ActionPolicyEngine({
        "enabled": True, "version": "v1",
        "bindings": {"test_tool": {"static_action": "test.act", "resources": {"target": "target"}}},
        "rules": [{"effect": "allow", "tenant": "acme", "agent": "agent-1", "tool": "test_tool", "actions": ["test.act"], "resources": [{"target": "*"}]}],
    })

    sec = RuntimeSecurity(
        policy=pol,
        approvals=ApprovalStore(":memory:"),
        delegations=DelegationAuthority(b"k" * 32),
        outcomes=env.ledger,
        provider="github-provider",
        effect_reconciler=env.reconciler,
    )

    intent_id = "intent-sec-1"
    coords = {
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "test_tool",
        "action": "test.act",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "arguments": {"target": "prod"},
    }
    env.ledger.intend(intent_id, "acme", json.dumps(coords, sort_keys=True))
    env.oracle.record_commit("dest-10", "acme", {"target": "prod"})

    receipt_payload = {
        "version": 1,
        "event_id": "event-sec",
        "intent_id": intent_id,
        "provider": "github-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "test_tool",
        "action": "test.act",
        "resource_digest": "res_dig",
        "argument_digest": "arg_dig",
        "policy_version": "v1",
        "state": "COMPLETED",
        "issued_at": 1000,
        "expires_at": 1100,
    }
    receipt = make_signed_receipt(priv, "key-1", receipt_payload)

    res = sec.reconcile_with_oracle(intent_id, receipt=receipt)
    assert res.status == "VERIFIED_EFFECT"
    assert res.observed is True

