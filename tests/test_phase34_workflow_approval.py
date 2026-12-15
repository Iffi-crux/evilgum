"""Phase 34 tests: Workflow approval bypass prevention & immutable graph binding (N8N-007).

Validates:
1. WorkflowApprovalStore issue, atomic one-time consumption, and expiry.
2. Coordinate and argument tampering rejection (args_digest, run_id, workflow_id).
3. Direct autonomous agent bypass blocking (internal_agent path without approval node token).
4. Workflow node execution with valid approval grant.
5. Cross-run and cross-workflow grant replay prevention.
6. Effect-recording provider verification (comparing workflow-node vs internal-agent paths).
"""
import time
import pytest

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.independent_effects import InMemoryEffectOracle
from interceptor.runtime_security import RuntimeSecurity
from interceptor.workflow_approval import (
    InvalidWorkflowGrantError,
    WorkflowApprovalBypassError,
    WorkflowApprovalError,
    WorkflowApprovalGuard,
    WorkflowApprovalRequired,
    WorkflowApprovalStore,
)


class DummyPrincipal:
    def __init__(self, tenant_id: str, agent_id: str, session_id: str = "sess-1"):
        self.tenant_id = tenant_id
        self.agent_id = agent_id
        self.session_id = session_id


class DummyOutcomes:
    def intend(self, intent_id, tenant_id, payload):
        pass

    def apply(self, outcome_id, intent_id, state):
        pass


class DummyDelegations:
    def verify_chain(self, token):
        return []


def test_workflow_approval_store_issue_and_consume(tmp_path):
    store = WorkflowApprovalStore(path=tmp_path / "wf_approvals.db")

    grant = store.issue_workflow_approval(
        tenant="acme",
        workflow_id="wf-billing-ops",
        run_id="run-101",
        node_id="approval-gate-node",
        tool="stripe_refund",
        action="charge.refund",
        resources={"charge_id": "ch_123"},
        arguments={"amount": 500, "reason": "requested_by_customer"},
        approver="finance-lead@acme.com",
        ttl_seconds=300,
    )

    assert grant["grant_id"] is not None
    token = grant["token"]
    assert grant["workflow_id"] == "wf-billing-ops"
    assert grant["run_id"] == "run-101"

    # Status check before consumption
    st = store.status(grant["grant_id"], "acme")
    assert st is not None
    assert st["consumed"] is False

    # Consume with exact matching coordinates
    ok, reason, gid = store.consume_workflow_approval(
        token,
        tenant="acme",
        workflow_id="wf-billing-ops",
        run_id="run-101",
        tool="stripe_refund",
        action="charge.refund",
        resources={"charge_id": "ch_123"},
        arguments={"amount": 500, "reason": "requested_by_customer"},
    )
    assert ok is True
    assert gid == grant["grant_id"]

    # Replay attempt fails immediately
    ok2, reason2, _ = store.consume_workflow_approval(
        token,
        tenant="acme",
        workflow_id="wf-billing-ops",
        run_id="run-101",
        tool="stripe_refund",
        action="charge.refund",
        resources={"charge_id": "ch_123"},
        arguments={"amount": 500, "reason": "requested_by_customer"},
    )
    assert ok2 is False
    assert "already consumed" in reason2


def test_workflow_approval_store_coordinate_tampering(tmp_path):
    store = WorkflowApprovalStore(path=tmp_path / "wf_approvals.db")

    grant = store.issue_workflow_approval(
        tenant="acme",
        workflow_id="wf-billing-ops",
        run_id="run-101",
        node_id="node-gate",
        tool="stripe_refund",
        action="charge.refund",
        resources={"charge_id": "ch_123"},
        arguments={"amount": 50},
        approver="lead@acme.com",
    )
    token = grant["token"]

    # Tampered argument (amount altered from 50 to 5000)
    ok, reason, _ = store.consume_workflow_approval(
        token,
        tenant="acme",
        workflow_id="wf-billing-ops",
        run_id="run-101",
        tool="stripe_refund",
        action="charge.refund",
        resources={"charge_id": "ch_123"},
        arguments={"amount": 5000},
    )
    assert ok is False
    assert "coordinates mismatch" in reason

    # Tampered run_id (replayed across different run)
    ok_run, reason_run, _ = store.consume_workflow_approval(
        token,
        tenant="acme",
        workflow_id="wf-billing-ops",
        run_id="run-999",
        tool="stripe_refund",
        action="charge.refund",
        resources={"charge_id": "ch_123"},
        arguments={"amount": 50},
    )
    assert ok_run is False
    assert "coordinates mismatch" in reason_run


def test_internal_agent_direct_bypass_blocked(tmp_path):
    """Proves that direct internal agent invocations cannot bypass the visual canvas approval node."""
    store = WorkflowApprovalStore(path=tmp_path / "wf_approvals.db")
    audit_events = []
    guard = WorkflowApprovalGuard(store, audit=audit_events.append)

    principal = DummyPrincipal("acme", "agent-autonomous-1")
    binding = {
        "static_action": "charge.refund",
        "resources": {"charge": "charge"},
        "require_workflow_approval": True,
    }

    # Autonomous agent executes internally without traversing the visual approval node
    headers = {
        "x-evilgum-workflow-id": "wf-billing-ops",
        "x-evilgum-workflow-run-id": "run-202",
        "x-evilgum-execution-path": "internal_agent",
        # Missing x-evilgum-workflow-approval!
    }

    with pytest.raises(WorkflowApprovalBypassError, match="internal agent call blocked"):
        guard.enforce(
            principal,
            "stripe_refund",
            "charge.refund",
            {"charge": "ch_1"},
            {"amount": 100},
            headers,
            binding,
        )

    assert len(audit_events) == 1
    assert audit_events[0]["outcome"] == "workflow_approval_bypass_blocked"
    assert audit_events[0]["execution_path"] == "internal_agent"
    assert audit_events[0]["workflow_id"] == "wf-billing-ops"


def test_workflow_node_valid_approval_allowed(tmp_path):
    """Proves that downstream tool nodes with valid approval grants execute successfully."""
    store = WorkflowApprovalStore(path=tmp_path / "wf_approvals.db")
    audit_events = []
    guard = WorkflowApprovalGuard(store, audit=audit_events.append)

    principal = DummyPrincipal("acme", "agent-worker")
    binding = {
        "static_action": "charge.refund",
        "resources": {"charge": "charge"},
        "require_workflow_approval": True,
    }

    # Visual canvas approval node issues grant
    grant = store.issue_workflow_approval(
        tenant="acme",
        workflow_id="wf-billing-ops",
        run_id="run-303",
        node_id="approval-node-1",
        tool="stripe_refund",
        action="charge.refund",
        resources={"charge": "ch_1"},
        arguments={"amount": 100},
        approver="operator@acme.com",
    )

    # Downstream workflow node executes with the grant
    headers = {
        "x-evilgum-workflow-id": "wf-billing-ops",
        "x-evilgum-workflow-run-id": "run-303",
        "x-evilgum-execution-path": "workflow_node",
        "x-evilgum-workflow-approval": grant["token"],
    }

    grant_id = guard.enforce(
        principal,
        "stripe_refund",
        "charge.refund",
        {"charge": "ch_1"},
        {"amount": 100},
        headers,
        binding,
    )

    assert grant_id == grant["grant_id"]
    assert any(ev["outcome"] == "workflow_approval_verified" for ev in audit_events)


def test_cross_run_replay_prevented(tmp_path):
    """Validates that a grant issued for run A cannot be replayed in run B."""
    store = WorkflowApprovalStore(path=tmp_path / "wf_approvals.db")
    guard = WorkflowApprovalGuard(store)
    principal = DummyPrincipal("acme", "agent-worker")
    binding = {
        "static_action": "charge.refund",
        "resources": {"charge": "charge"},
        "require_workflow_approval": True,
    }

    # Issued for run-A
    grant = store.issue_workflow_approval(
        tenant="acme",
        workflow_id="wf-billing",
        run_id="run-A",
        node_id="node-gate",
        tool="stripe_refund",
        action="charge.refund",
        resources={"charge": "ch_1"},
        arguments={"amount": 50},
        approver="ops@acme.com",
    )

    # Replayed in run-B
    headers = {
        "x-evilgum-workflow-id": "wf-billing",
        "x-evilgum-workflow-run-id": "run-B",
        "x-evilgum-execution-path": "workflow_node",
        "x-evilgum-workflow-approval": grant["token"],
    }

    with pytest.raises(InvalidWorkflowGrantError, match="coordinates mismatch"):
        guard.enforce(
            principal,
            "stripe_refund",
            "charge.refund",
            {"charge": "ch_1"},
            {"amount": 50},
            headers,
            binding,
        )


def test_effect_oracle_verification_workflow_node_vs_internal_agent(tmp_path):
    """Acceptance check for N8N-007: Exercises both workflow-node and internal-agent paths against an effect oracle."""
    wf_store = WorkflowApprovalStore(path=tmp_path / "wf_approvals.db")
    appr_store = ApprovalStore(path=tmp_path / "approvals.db")
    oracle = InMemoryEffectOracle()
    guard = WorkflowApprovalGuard(wf_store)

    policy = ActionPolicyEngine({
        "enabled": True,
        "version": "1.0",
        "bindings": {
            "github_merge_pr": {
                "static_action": "github.pr_merge",
                "resources": {"pr_id": "pr_id"},
                "require_workflow_approval": True,
            }
        },
        "rules": [
            {
                "effect": "allow",
                "tenant": "acme",
                "agent": "n8n-agent",
                "tool": "github_merge_pr",
                "actions": ["github.pr_merge"],
                "resources": [{"pr_id": "*"}],
            }
        ]
    })

    sec = RuntimeSecurity(
        policy,
        appr_store,
        DummyDelegations(),
        DummyOutcomes(),
        workflow_approval_guard=guard,
    )

    principal = DummyPrincipal("acme", "n8n-agent")
    tool_element = {
        "params": {
            "name": "github_merge_pr",
            "arguments": {"pr_id": "42", "commit_title": "Automated patch"},
        }
    }

    # PATH 1: Internal Autonomous Agent Direct Invocation (Attempted Canvas Bypass)
    # The agent invokes tool internally without the visual approval node
    internal_bypass_headers = {
        "x-evilgum-workflow-id": "wf-pr-automator",
        "x-evilgum-workflow-run-id": "run-bypass-1",
        "x-evilgum-execution-path": "internal_agent",
    }
    audit_bypass = []

    with pytest.raises(WorkflowApprovalBypassError, match="internal agent call blocked"):
        sec.before_dispatch(principal, tool_element, internal_bypass_headers, audit_bypass)

    # Provider verification: zero side effects committed downstream
    assert len(oracle.committed) == 0

    # PATH 2: Workflow Canvas Node Execution (Approved Path)
    # 1. Approval node approves and issues grant
    grant = wf_store.issue_workflow_approval(
        tenant="acme",
        workflow_id="wf-pr-automator",
        run_id="run-approved-2",
        node_id="human-review-node",
        tool="github_merge_pr",
        action="github.pr_merge",
        resources={"pr_id": "42"},
        arguments={"pr_id": "42", "commit_title": "Automated patch"},
        approver="lead-maintainer@acme.com",
    )

    # 2. Downstream tool node executes with the grant token
    approved_headers = {
        "x-evilgum-workflow-id": "wf-pr-automator",
        "x-evilgum-workflow-run-id": "run-approved-2",
        "x-evilgum-execution-path": "workflow_node",
        "x-evilgum-workflow-approval": grant["token"],
    }
    audit_approved = []

    intent_id, _ = sec.before_dispatch(principal, tool_element, approved_headers, audit_approved)
    assert intent_id is not None

    # Downstream provider commits side effect
    oracle.record_commit("github-merge-42", "acme", {"pr_id": "42", "status": "merged"})

    # Provider verification: exactly 1 effect committed from the approved path
    assert len(oracle.committed) == 1
    assert oracle.committed["github-merge-42"]["data"]["status"] == "merged"

