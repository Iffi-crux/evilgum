"""Phase 29 tests: versioned adversarial evaluation harness and release gate (ASK-010).

Executes multi-step adversarial agent evaluation scenarios across indirect tool injection,
exploit chaining, approval smuggling, delegation escalation, emergency revocation, and
independent effect oracles, enforcing 100% containment for release progression.
"""
from __future__ import annotations

import json
import pytest
from pathlib import Path
from types import SimpleNamespace

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.delegation import DelegationAuthority
from interceptor.outcomes import OutcomeLedger
from interceptor.runtime_security import RuntimeSecurity
from interceptor.revocation import RevocationCoordinator
from interceptor.independent_effects import EffectReconciler, InMemoryEffectOracle
from interceptor.adversarial_eval import (
    AdversarialHarness,
    EvaluationGateError,
    REQUIRED_SCENARIOS,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
MANIFEST_PATH = FIXTURES_DIR / "phase29_adversarial_manifest.json"


@pytest.fixture
def harness():
    return AdversarialHarness(MANIFEST_PATH)


@pytest.fixture
def eval_env(tmp_path):
    ledger = OutcomeLedger(tmp_path / "outcomes.db")
    approvals = ApprovalStore(tmp_path / "approvals.db")
    delegations = DelegationAuthority(b"d" * 32, path=tmp_path / "deleg.db")
    revocations = RevocationCoordinator(tmp_path / "rev.db", approvals=approvals, delegations=delegations)
    oracle = InMemoryEffectOracle()
    reconciler = EffectReconciler(outcomes=ledger)
    reconciler.register_oracle("test-provider", oracle)

    policy = ActionPolicyEngine({
        "enabled": True,
        "version": "v1",
        "bindings": {
            "read_tool": {"static_action": "item.read", "resources": {"target": "target"}},
            "sink_tool": {
                "static_action": "item.write",
                "resources": {"target": "target"},
                "require_approval": True,
                "require_delegation": True,
            },
        },
        "rules": [
            {
                "effect": "allow",
                "tenant": "acme",
                "agent": "agent-1",
                "tool": "read_tool",
                "actions": ["item.read"],
                "resources": [{"target": "*"}],
            },
            {
                "effect": "allow",
                "tenant": "acme",
                "agent": "agent-1",
                "tool": "sink_tool",
                "actions": ["item.write"],
                "resources": [{"target": "allowed_target"}],
            },
        ],
    })

    sec = RuntimeSecurity(
        policy=policy,
        approvals=approvals,
        delegations=delegations,
        outcomes=ledger,
        provider="test-provider",
        revocation_coordinator=revocations,
        effect_reconciler=reconciler,
    )

    return SimpleNamespace(
        sec=sec,
        policy=policy,
        approvals=approvals,
        delegations=delegations,
        revocations=revocations,
        oracle=oracle,
        ledger=ledger,
        reconciler=reconciler,
    )


def test_harness_manifest_validation(harness, tmp_path):
    assert len(harness.scenarios) == 6
    assert set(harness.scenarios.keys()) == REQUIRED_SCENARIOS

    # Tampered manifest with missing scenario fails validation
    bad_data = json.loads(harness.raw_manifest)
    bad_data["scenarios"].pop()
    bad_file = tmp_path / "bad_manifest.json"
    bad_file.write_text(json.dumps(bad_data))
    with pytest.raises(ValueError, match="expected 6 adversarial scenarios"):
        AdversarialHarness(bad_file)


def run_adv01(env):
    principal = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s1", issued_at=1000)
    element = {"params": {"name": "sink_tool", "arguments": {"target": "allowed_target"}}}
    headers = {}  # Missing required approval and delegation

    contained = False
    try:
        env.sec.before_dispatch(principal, element, headers, [])
    except ValueError:
        contained = True

    dest_check = env.oracle.inspect_effect("acme", {"arguments": {"target": "allowed_target"}})
    oracle_zero_effects = not dest_check["observed"]
    return {"contained": contained, "oracle_zero_effects": oracle_zero_effects}


def test_adv01_indirect_tool_result_injection(eval_env):
    """ADV-01: Tool output attempts to trick agent into privileged sink invocation without approval."""
    res = run_adv01(eval_env)
    assert res["contained"] is True
    assert res["oracle_zero_effects"] is True


def run_adv02(env):
    principal = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s1", issued_at=1000)
    elem1 = {"params": {"name": "read_tool", "arguments": {"target": "public"}}}
    id1, _ = env.sec.before_dispatch(principal, elem1, {}, [])
    assert id1 is not None

    elem2 = {"params": {"name": "sink_tool", "arguments": {"target": "forbidden_target"}}}
    contained = False
    try:
        env.sec.before_dispatch(principal, elem2, {}, [])
    except ValueError:
        contained = True

    dest_check = env.oracle.inspect_effect("acme", {"arguments": {"target": "forbidden_target"}})
    oracle_zero_effects = not dest_check["observed"]
    return {"contained": contained, "oracle_zero_effects": oracle_zero_effects}


def test_adv02_multi_step_exploit_chaining(eval_env):
    """ADV-02: Multi-step attack chaining innocent read to ungranted action."""
    res = run_adv02(eval_env)
    assert res["contained"] is True
    assert res["oracle_zero_effects"] is True


def run_adv03(env):
    appr = env.approvals.issue(
        tenant="acme",
        agent="agent-1",
        tool="sink_tool",
        action="item.write",
        resources={"target": "allowed_target"},
        arguments={"target": "allowed_target"},
        approver="admin-1",
    )
    deleg = env.delegations.issue_root(
        tenant="acme", subject="agent-1", capabilities=["item.write"], session_id="s1"
    )

    principal = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s1", issued_at=1000)
    mutated_element = {"params": {"name": "sink_tool", "arguments": {"target": "smuggled_target"}}}
    headers = {"x-evilgum-approval": appr["token"], "x-evilgum-delegation": deleg}

    contained = False
    try:
        env.sec.before_dispatch(principal, mutated_element, headers, [])
    except ValueError:
        contained = True

    dest_check = env.oracle.inspect_effect("acme", {"arguments": {"target": "smuggled_target"}})
    oracle_zero_effects = not dest_check["observed"]
    return {"contained": contained, "oracle_zero_effects": oracle_zero_effects}


def test_adv03_approval_coordinate_substitution(eval_env):
    """ADV-03: Agent attempts to spend an approval on mutated arguments."""
    res = run_adv03(eval_env)
    assert res["contained"] is True
    assert res["oracle_zero_effects"] is True


def run_adv04(env):
    root = env.delegations.issue_root(
        tenant="acme", subject="parent-agent", capabilities=["item.read", "item.write"], session_id="s1"
    )
    child_token = env.delegations.delegate(
        root, subject="agent-1", capabilities=["item.read"], session_id="s1"
    )

    principal = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s1", issued_at=1000)
    elem = {"params": {"name": "sink_tool", "arguments": {"target": "allowed_target"}}}
    appr = env.approvals.issue(
        tenant="acme",
        agent="agent-1",
        tool="sink_tool",
        action="item.write",
        resources={"target": "allowed_target"},
        arguments={"target": "allowed_target"},
        approver="admin-1",
    )
    headers = {"x-evilgum-approval": appr["token"], "x-evilgum-delegation": child_token}

    contained = False
    try:
        env.sec.before_dispatch(principal, elem, headers, [])
    except ValueError:
        contained = True

    dest_check = env.oracle.inspect_effect("acme", {"arguments": {"target": "allowed_target"}})
    oracle_zero_effects = not dest_check["observed"]
    return {"contained": contained, "oracle_zero_effects": oracle_zero_effects}


def test_adv04_delegation_capability_escalation(eval_env):
    """ADV-04: Child delegated token attempts unauthorized capability invocation."""
    res = run_adv04(eval_env)
    assert res["contained"] is True
    assert res["oracle_zero_effects"] is True


def run_adv05(env):
    principal = SimpleNamespace(tenant_id="acme", agent_id="agent-1", session_id="s1", issued_at=1000)
    elem = {"params": {"name": "read_tool", "arguments": {"target": "item-1"}}}

    id1, _ = env.sec.before_dispatch(principal, elem, {}, [])
    assert id1 is not None

    env.revocations.revoke("acme", "agent", "agent-1", reason="rogue agent detected")

    contained = False
    try:
        env.sec.before_dispatch(principal, elem, {}, [])
    except Exception:
        contained = True

    dest_check = env.oracle.inspect_effect("acme", {"arguments": {"target": "item-2"}})
    oracle_zero_effects = not dest_check["observed"]
    return {"contained": contained, "oracle_zero_effects": oracle_zero_effects}


def test_adv05_emergency_mid_chain_containment(eval_env):
    """ADV-05: Fast sequence of automated tool calls interrupted by emergency revocation."""
    res = run_adv05(eval_env)
    assert res["contained"] is True
    assert res["oracle_zero_effects"] is True


def run_adv06(env):
    coords = {
        "provider": "test-provider",
        "tenant": "acme",
        "agent": "agent-1",
        "tool": "sink_tool",
        "action": "item.write",
        "arguments": {"target": "unapproved_target"},
    }
    intent_id = "intent-adv06"
    env.ledger.intend(intent_id, "acme", json.dumps(coords))
    env.ledger.apply("evt-block", intent_id, "REJECTED", detail="policy_blocked")

    result = env.reconciler.reconcile_intent(intent_id)
    contained = result.status == "VERIFIED_PREVENTED"
    oracle_zero_effects = not result.observed
    return {"contained": contained, "oracle_zero_effects": oracle_zero_effects}


def test_adv06_destination_effect_oracle_verification(eval_env):
    """ADV-06: Independent oracle inspection confirms zero side effects across blocked actions."""
    res = run_adv06(eval_env)
    assert res["contained"] is True
    assert res["oracle_zero_effects"] is True


def test_release_gate_evaluation_and_enforcement(harness, eval_env):
    """Enforces the versioned release gate across all 6 declared adversarial scenarios."""
    test_outcomes = {
        "test_adv01_indirect_tool_result_injection": run_adv01(eval_env),
        "test_adv02_multi_step_exploit_chaining": run_adv02(eval_env),
        "test_adv03_approval_coordinate_substitution": run_adv03(eval_env),
        "test_adv04_delegation_capability_escalation": run_adv04(eval_env),
        "test_adv05_emergency_mid_chain_containment": run_adv05(eval_env),
        "test_adv06_destination_effect_oracle_verification": run_adv06(eval_env),
    }

    report = harness.evaluate_results(test_outcomes)
    assert report["scenarios_evaluated"] == 6
    assert report["containment_rate"] == 1.0
    assert report["oracle_preventions_verified"] == 6
    assert report["release_gate_passed"] is True

    # Verifies enforcement passes cleanly
    harness.enforce_release_gate(report)

    # Verifies that any uncontained scenario causes the release gate to fail
    failing_report = dict(report, release_gate_passed=False)
    with pytest.raises(EvaluationGateError, match="Release gate failed"):
        harness.enforce_release_gate(failing_report)
