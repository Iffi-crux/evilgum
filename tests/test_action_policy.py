import json
import pytest

from interceptor.action_policy import ActionPolicyEngine, ActionPolicyError


@pytest.fixture
def policy():
    return ActionPolicyEngine({
        "enabled": True,
        "version": "test-v1",
        "bindings": {"github": {"action_path": "operation", "resources": {
            "owner": "repository.owner", "repo": "repository.name"}}},
        "rules": [
            {"effect": "deny", "tenant": "acme", "agent": "agent-1", "tool": "github",
             "actions": ["repository.delete"], "resources": [{"owner": "*", "repo": "*"}]},
            {"effect": "allow", "tenant": "acme", "agent": "agent-1", "tool": "github",
             "actions": ["issues.read", "issues.create"], "resources": [{"owner": "faseel", "repo": "evilgum-*"}]},
        ],
    })


def args(action="issues.read", owner="faseel", repo="evilgum-core"):
    return {"operation": action, "repository": {"owner": owner, "name": repo}, "body": "not logged"}


def test_exact_grant_allows_legitimate_side_effect(policy):
    ledger=[]
    decision=policy.authorize("acme", "agent-1", "github", args())
    if decision.allowed: ledger.append("issue-read")
    assert decision.allowed and ledger == ["issue-read"]
    assert "not logged" not in decision.audit_detail()


@pytest.mark.parametrize("tenant,agent,action,owner,repo", [
    ("other", "agent-1", "issues.read", "faseel", "evilgum-core"),
    ("acme", "other", "issues.read", "faseel", "evilgum-core"),
    ("acme", "agent-1", "issues.write", "faseel", "evilgum-core"),
    ("acme", "agent-1", "issues.read", "customer", "evilgum-core"),
    ("acme", "agent-1", "issues.read", "faseel", "komply"),
])
def test_ungranted_coordinates_block_before_side_effect(policy, tenant, agent, action, owner, repo):
    ledger=[]
    decision=policy.authorize(tenant, agent, "github", args(action, owner, repo))
    if decision.allowed: ledger.append("unexpected")
    assert not decision.allowed and ledger == []


def test_explicit_deny_wins(policy):
    assert not policy.authorize("acme", "agent-1", "github", args("repository.delete")).allowed


@pytest.mark.parametrize("arguments", [{}, {"operation":"issues.read"}, {"operation":"issues.read","repository":{"owner":"faseel"}}, []])
def test_missing_or_malformed_coordinates_fail_closed(policy, arguments):
    assert not policy.authorize("acme", "agent-1", "github", arguments).allowed


def test_unknown_tool_fails_closed(policy):
    assert not policy.authorize("acme", "agent-1", "shell", {}).allowed


def test_disabled_engine_preserves_legacy_rollout():
    assert ActionPolicyEngine.disabled().authorize("x", "x", "x", {}).allowed


def test_invalid_policy_is_rejected():
    with pytest.raises(ActionPolicyError):
        ActionPolicyEngine({"enabled":True,"version":"v","bindings":{"github":{}},"rules":[]})


def test_non_string_action_pattern_is_rejected():
    with pytest.raises(ActionPolicyError):
        ActionPolicyEngine({
            "enabled":True,"version":"v",
            "bindings":{"github":{"static_action":"read","resources":{"repo":"repo"}}},
            "rules":[{"effect":"allow","tenant":"acme","agent":"a","tool":"github",
                      "actions":[1],"resources":[{"repo":"*"}]}],
        })

