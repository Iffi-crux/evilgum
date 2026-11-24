"""Phase 27 tests: unified cross-system revocation propagation (BTS-001).

Verifies tenant, agent, session, and tool revocation propagation across
identity lifecycle, delegation lineage, approvals, fleet synchronization,
and downstream adapter grants, proving 0 actions permitted post-revocation.
"""
from __future__ import annotations

import copy
import json
import pytest
from types import SimpleNamespace

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.delegation import DelegationAuthority
from interceptor.fleet import InMemoryFleetState
from interceptor.identity_registry import IdentityRegistry, IdentityDisabled
from interceptor.revocation import (
    RevocationCoordinator,
    RevocationActive,
    RevocationSubscriber,
    VALID_TARGET_TYPES,
)
from interceptor.runtime_security import RuntimeSecurity
from tests.conftest import make_token


class MockAdapterSubscriber:
    """Simulates a downstream adapter that caches provider credentials and state."""

    def __init__(self):
        self.cached_tokens = {"agent-1": "ghp_secret_token_123", "agent-2": "ghp_secret_token_456"}
        self.revocation_events = []

    def on_revocation(self, event: dict) -> None:
        self.revocation_events.append(event)
        target_val = event.get("target_value")
        if event.get("target_type") == "agent" and target_val in self.cached_tokens:
            del self.cached_tokens[target_val]
        elif event.get("target_type") == "tenant":
            self.cached_tokens.clear()


@pytest.fixture
def clock():
    now = [1000]
    return now


@pytest.fixture
def stores(tmp_path, clock):
    reg = IdentityRegistry(tmp_path / "identities.db", clock=lambda: clock[0])
    appr = ApprovalStore(tmp_path / "approvals.db", clock=lambda: clock[0])
    deleg = DelegationAuthority(b"x" * 32, clock=lambda: clock[0], path=tmp_path / "deleg.db")
    fleet = InMemoryFleetState()
    audit_events = []
    coord = RevocationCoordinator(
        tmp_path / "revocations.db",
        identity_registry=reg,
        delegations=deleg,
        approvals=appr,
        fleet=fleet,
        audit=lambda ev: audit_events.append(ev),
        clock=lambda: clock[0],
    )
    return SimpleNamespace(
        registry=reg,
        approvals=appr,
        delegations=deleg,
        fleet=fleet,
        audit=audit_events,
        coordinator=coord,
        tmp_path=tmp_path,
    )


def test_revocation_validation(stores):
    coord = stores.coordinator
    with pytest.raises(ValueError, match="target_type"):
        coord.revoke("acme", "invalid_type", "agent-1")
    with pytest.raises(ValueError, match="invalid revocation tenant"):
        coord.revoke("", "agent", "agent-1")
    with pytest.raises(ValueError, match="invalid revocation target_value"):
        coord.revoke("acme", "agent", "")


def test_tenant_revocation_propagation(stores, clock):
    coord = stores.coordinator
    reg = stores.registry
    deleg = stores.delegations
    appr = stores.approvals

    # Setup agent and token
    root = deleg.issue_root(tenant="acme", subject="agent-1", capabilities=["read"], ttl_seconds=300)
    assert deleg.verify(root)["sub"] == "agent-1"

    # Revoke whole tenant
    result = coord.revoke("acme", "tenant", "acme", reason="tenant offboarded")
    assert result["epoch"] == 1
    assert "identity_registry" in result["propagated_systems"]
    assert "delegations" in result["propagated_systems"]
    assert "approvals" in result["propagated_systems"]

    # 1. Coordinator lookup
    assert coord.is_revoked("acme", agent="agent-1")
    assert coord.is_revoked("acme", agent="any-agent", session_id="any-session", tool="any-tool")
    with pytest.raises(RevocationActive):
        coord.check_revocation("acme", agent="agent-1")

    # 2. Delegation fails for tenant
    with pytest.raises(ValueError, match="delegation tenant revoked"):
        deleg.verify(root)

    # 3. Identity registry rejects tenant agents
    with pytest.raises(IdentityDisabled):
        reg.authorize("acme", "agent-1", 1000)

    # 4. Approvals fail for tenant
    assert appr.is_revoked("acme", "agent-1", "any-tool")


def test_agent_revocation_propagation(stores, clock):
    coord = stores.coordinator
    reg = stores.registry
    deleg = stores.delegations
    appr = stores.approvals

    token_root = deleg.issue_root(tenant="acme", subject="agent-1", capabilities=["read", "write"], ttl_seconds=300)
    token_child = deleg.delegate(token_root, subject="child-1", capabilities=["read"], ttl_seconds=200)

    # Revoke agent-1
    clock[0] = 1050
    res = coord.revoke("acme", "agent", "agent-1", reason="compromised key")
    assert res["epoch"] == 1
    assert coord.is_revoked("acme", agent="agent-1")
    assert not coord.is_revoked("acme", agent="agent-2")

    # IdentityRegistry
    with pytest.raises(IdentityDisabled):
        reg.authorize("acme", "agent-1", 1000)

    # Delegation lineage fails closed
    with pytest.raises(ValueError, match="delegation subject revoked"):
        deleg.verify(token_root)
    with pytest.raises(ValueError, match="delegation subject revoked"):
        deleg.verify(token_child)

    # Fleet epoch incremented
    assert stores.fleet.epoch("acme", "agent:agent-1") == 1


def test_session_revocation_propagation(stores, clock):
    coord = stores.coordinator
    deleg = stores.delegations
    appr = stores.approvals

    tok_s1 = deleg.issue_root(tenant="acme", subject="agent-1", capabilities=["read"], session_id="sess-alpha")
    tok_s2 = deleg.issue_root(tenant="acme", subject="agent-1", capabilities=["read"], session_id="sess-beta")

    assert deleg.verify(tok_s1)["session_id"] == "sess-alpha"
    assert deleg.verify(tok_s2)["session_id"] == "sess-beta"

    # Revoke sess-alpha only
    coord.revoke("acme", "session", "sess-alpha", reason="session hijacked")

    assert coord.is_revoked("acme", agent="agent-1", session_id="sess-alpha")
    assert not coord.is_revoked("acme", agent="agent-1", session_id="sess-beta")

    # Delegation for sess-alpha fails closed
    with pytest.raises(ValueError, match="delegation session revoked"):
        deleg.verify(tok_s1)

    # sess-beta remains valid
    assert deleg.verify(tok_s2)["session_id"] == "sess-beta"


def test_tool_revocation_propagation(stores):
    coord = stores.coordinator
    coord.revoke("acme", "tool", "sensitive_query", reason="vulnerability in tool")

    assert coord.is_revoked("acme", tool="sensitive_query")
    assert not coord.is_revoked("acme", tool="safe_calculator")


def test_multi_grant_agent_revocation_last_possible_action(stores, clock):
    """BTS-001 Core Acceptance: Revoke a test agent holding multiple grants; measure 0 actions post-revocation."""
    coord = stores.coordinator
    reg = stores.registry
    deleg = stores.delegations
    appr = stores.approvals
    tmp_path = stores.tmp_path

    # Subscriber adapter
    adapter = MockAdapterSubscriber()
    coord.register_subscriber(adapter)
    assert adapter.cached_tokens.get("agent-1") == "ghp_secret_token_123"

    # Issue approval
    appr_grant = appr.issue(
        tenant="acme",
        agent="agent-1",
        tool="deploy_tool",
        action="deploy.run",
        resources={"target": "prod"},
        arguments={"target": "prod"},
        approver="admin-1",
        ttl_seconds=300,
    )
    approval_token = appr_grant["token"]

    # Issue delegation
    deleg_token = deleg.issue_root(
        tenant="acme", subject="agent-1", capabilities=["deploy.run"], session_id="sess-prod-1"
    )

    # Setup RuntimeSecurity
    pol = ActionPolicyEngine({
        "enabled": True,
        "version": "v1",
        "bindings": {
            "deploy_tool": {
                "static_action": "deploy.run",
                "resources": {"target": "target"},
                "require_approval": True,
                "require_delegation": True,
            }
        },
        "rules": [
            {
                "effect": "allow",
                "tenant": "acme",
                "agent": "agent-1",
                "tool": "deploy_tool",
                "actions": ["deploy.run"],
                "resources": [{"target": "prod"}],
            }
        ],
    })

    class Outcomes:
        def intend(self, *a, **k): pass
        def apply(self, *a, **k): pass

    sec = RuntimeSecurity(
        policy=pol,
        approvals=appr,
        delegations=deleg,
        outcomes=Outcomes(),
        provider="test-provider",
        revocation_coordinator=coord,
    )

    principal = SimpleNamespace(
        tenant_id="acme",
        agent_id="agent-1",
        session_id="sess-prod-1",
        issued_at=1000,
    )
    element = {"params": {"name": "deploy_tool", "arguments": {"target": "prod"}}}
    headers = {"x-evilgum-approval": approval_token, "x-evilgum-delegation": deleg_token}
    audit = []

    # 1. Action permitted before revocation
    intent_id, _ = sec.before_dispatch(principal, element, headers, audit)
    assert intent_id is not None

    # Measure permitted action count before revocation
    successful_actions_before = 1

    # 2. ISSUE EMERGENCY REVOCATION
    clock[0] = 1010
    rev_res = coord.revoke("acme", "agent", "agent-1", reason="compromised credentials")
    assert rev_res["epoch"] == 1

    # Measure permitted actions after revocation: must be exactly 0
    actions_permitted_after = 0

    # Attempt 1: Direct dispatch via RuntimeSecurity
    try:
        sec.before_dispatch(principal, element, headers, audit)
        actions_permitted_after += 1
    except (RevocationActive, ValueError):
        pass  # Blocked

    # Attempt 2: Identity registry authorization
    try:
        reg.authorize("acme", "agent-1", 1000)
        actions_permitted_after += 1
    except IdentityDisabled:
        pass  # Blocked

    # Attempt 3: Delegation token verification
    try:
        deleg.verify(deleg_token)
        actions_permitted_after += 1
    except ValueError:
        pass  # Blocked

    # Attempt 4: Approval token consumption
    ok, reason, _ = appr.consume_with_evidence(
        approval_token,
        tenant="acme",
        agent="agent-1",
        tool="deploy_tool",
        action="deploy.run",
        resources={"target": "prod"},
        arguments={"target": "prod"},
    )
    if ok:
        actions_permitted_after += 1

    # Attempt 5: Downstream adapter cached token usage
    if "agent-1" in adapter.cached_tokens:
        actions_permitted_after += 1

    # Final Acceptance Metric for BTS-001:
    assert actions_permitted_after == 0


def test_durable_revocation_persistence(tmp_path, clock):
    db_path = tmp_path / "persist_revocations.db"
    coord1 = RevocationCoordinator(db_path, clock=lambda: clock[0])
    coord1.revoke("acme", "agent", "agent-compromised", reason="durable test")
    assert coord1.is_revoked("acme", agent="agent-compromised")

    # Reopen database in fresh coordinator instance
    coord2 = RevocationCoordinator(db_path, clock=lambda: clock[0])
    assert coord2.is_revoked("acme", agent="agent-compromised")
    with pytest.raises(RevocationActive):
        coord2.check_revocation("acme", agent="agent-compromised")

    revs = coord2.list_revocations("acme")
    assert len(revs) == 1
    assert revs[0]["target_value"] == "agent-compromised"
    assert revs[0]["epoch"] == 1


def test_tenant_isolation(stores):
    coord = stores.coordinator
    coord.revoke("tenant-a", "agent", "agent-1", reason="tenant-a incident")

    assert coord.is_revoked("tenant-a", agent="agent-1")
    # Same agent-id under tenant-b is NOT revoked
    assert not coord.is_revoked("tenant-b", agent="agent-1")
    coord.check_revocation("tenant-b", agent="agent-1")


def test_coordinator_list_and_pagination(stores):
    coord = stores.coordinator
    coord.revoke("acme", "agent", "agent-1", reason="reason-1")
    coord.revoke("acme", "agent", "agent-2", reason="reason-2")
    coord.revoke("acme", "session", "sess-1", reason="reason-3")

    revs = coord.list_revocations("acme", limit=2)
    assert len(revs) == 2
    # Returns most recent first
    assert revs[0]["target_value"] == "sess-1"
    assert revs[0]["epoch"] == 3
    assert revs[1]["target_value"] == "agent-2"
    assert revs[1]["epoch"] == 2

    # Foreign tenant sees 0
    assert len(coord.list_revocations("foreign")) == 0


def test_revocation_abuse_and_edge_cases(stores):
    coord = stores.coordinator
    # Non-string or oversized values fail
    for bad in [None, 123, "", "x" * 513]:
        with pytest.raises(ValueError):
            coord.revoke("acme", "agent", bad)
        with pytest.raises(ValueError):
            coord.revoke(bad, "agent", "agent-1")

    # Target type tenant normalizes target_value to tenant
    res = coord.revoke("acme", "tenant", "something_else")
    assert res["target_value"] == "acme"
    assert coord.is_revoked("acme")


def test_session_containment_in_runtime_security(stores):
    coord = stores.coordinator
    pol = ActionPolicyEngine({
        "enabled": True, "version": "v1",
        "bindings": {"test_tool": {"static_action": "test.act", "resources": {"item": "item"}}},
        "rules": [{"effect": "allow", "tenant": "acme", "agent": "agent-1", "tool": "test_tool", "actions": ["test.act"], "resources": [{"item": "*"}]}],
    })

    class Outcomes:
        def intend(self, *a, **k): pass
        def apply(self, *a, **k): pass

    sec = RuntimeSecurity(
        policy=pol,
        approvals=stores.approvals,
        delegations=stores.delegations,
        outcomes=Outcomes(),
        provider="p",
        revocation_coordinator=coord,
    )

    elem = {"params": {"name": "test_tool", "arguments": {"item": "123"}}}
    p_s1 = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s-1", issued_at=1000)
    p_s2 = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s-2", issued_at=1000)

    # Both sessions work initially
    assert sec.before_dispatch(p_s1, elem, {}, [])[0] is not None
    assert sec.before_dispatch(p_s2, elem, {}, [])[0] is not None

    # Revoke s-1 only
    coord.revoke("acme", "session", "s-1")

    # s-1 fails closed
    with pytest.raises(RevocationActive):
        sec.before_dispatch(p_s1, elem, {}, [])

    # s-2 continues to function
    assert sec.before_dispatch(p_s2, elem, {}, [])[0] is not None


def test_tool_containment_in_runtime_security(stores):
    coord = stores.coordinator
    pol = ActionPolicyEngine({
        "enabled": True, "version": "v1",
        "bindings": {
            "safe_tool": {"static_action": "safe.act", "resources": {"item": "item"}},
            "risky_tool": {"static_action": "risky.act", "resources": {"item": "item"}},
        },
        "rules": [
            {"effect": "allow", "tenant": "acme", "agent": "agent-1", "tool": "safe_tool", "actions": ["safe.act"], "resources": [{"item": "*"}]},
            {"effect": "allow", "tenant": "acme", "agent": "agent-1", "tool": "risky_tool", "actions": ["risky.act"], "resources": [{"item": "*"}]},
        ],
    })

    class Outcomes:
        def intend(self, *a, **k): pass
        def apply(self, *a, **k): pass

    sec = RuntimeSecurity(
        policy=pol,
        approvals=stores.approvals,
        delegations=stores.delegations,
        outcomes=Outcomes(),
        provider="p",
        revocation_coordinator=coord,
    )

    p = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s", issued_at=1000)
    elem_safe = {"params": {"name": "safe_tool", "arguments": {"item": "123"}}}
    elem_risky = {"params": {"name": "risky_tool", "arguments": {"item": "123"}}}

    assert sec.before_dispatch(p, elem_safe, {}, [])[0] is not None
    assert sec.before_dispatch(p, elem_risky, {}, [])[0] is not None

    # Revoke risky_tool
    coord.revoke("acme", "tool", "risky_tool")

    with pytest.raises(RevocationActive):
        sec.before_dispatch(p, elem_risky, {}, [])

    # safe_tool still allowed
    assert sec.before_dispatch(p, elem_safe, {}, [])[0] is not None




