"""Live action-policy replacement (hosted portal rules) and literal resources."""
import json

import httpx
import pytest

from interceptor.action_policy import ActionPolicyEngine, ActionPolicyError
from interceptor.approvals import ApprovalStore
from interceptor.delegation import DelegationAuthority
from interceptor.outcomes import OutcomeLedger
from interceptor.runtime_security import RuntimeSecurity
from tests.conftest import make_token


def any_arguments(tenant, tool):
    """The hosted default: the tool with any arguments, bound by a literal."""
    return ({tool: {"static_action": "call", "resources": {"tool": "=" + tool}}},
            [{"effect": "allow", "tenant": tenant, "agent": "*", "tool": tool, "actions": ["call"],
              "resources": [{"tool": tool}]}])


def document(tenant="default", tool="calculate_math", **binding_extra):
    bindings, rules = any_arguments(tenant, tool)
    bindings[tool].update(binding_extra)
    return {"enabled": True, "version": "v1", "bindings": bindings, "rules": rules}


def test_literal_resource_binds_a_tool_without_argument_fields():
    policy = ActionPolicyEngine(document())
    assert policy.authorize("default", "agent-1", "calculate_math", {}).allowed
    assert policy.authorize("default", "agent-1", "calculate_math", {"a": 1}).allowed
    assert not policy.authorize("other", "agent-1", "calculate_math", {}).allowed
    with pytest.raises(ActionPolicyError):
        ActionPolicyEngine({**document(), "bindings": {"calculate_math": {"static_action": "call", "resources": {"tool": "="}}}})


def test_replace_swaps_in_place_and_rejects_invalid_documents():
    policy = ActionPolicyEngine(document())
    shared = policy  # proxy, runtime security and workflow gate hold this same object
    narrowed = {"enabled": True, "version": "v2",
                "bindings": {"calculate_math": {"static_action": "call", "resources": {"workspace": "workspace"}}},
                "rules": [{"effect": "allow", "tenant": "default", "agent": "*", "tool": "calculate_math",
                           "actions": ["call"], "resources": [{"workspace": "test"}]}]}
    policy.replace(narrowed)
    assert shared.version == "v2" and shared.document() == narrowed
    assert shared.authorize("default", "a", "calculate_math", {"workspace": "test"}).allowed
    assert not shared.authorize("default", "a", "calculate_math", {"workspace": "prod"}).allowed
    with pytest.raises(ActionPolicyError):
        policy.replace({"enabled": True, "version": "bad", "bindings": {"calculate_math": {"resources": {}}}, "rules": []})
    assert shared.version == "v2"  # an invalid document leaves the policy intact


@pytest.fixture
def live(build, tmp_path, monkeypatch):
    path = tmp_path / "action-policy.json"
    path.write_text(json.dumps(document()))
    monkeypatch.setenv("ACTION_POLICY_PATH", str(path))
    monkeypatch.setenv("ACTION_POLICY_MUTABLE", "true")
    for name in ("ACTION_POLICY_MANIFEST_PATH", "ACTION_POLICY_SIGNATURE_PATH", "ACTION_POLICY_TRUST_FILE",
                 "ACTION_POLICY_SIGNATURE_REQUIRED"):
        monkeypatch.delenv(name, raising=False)
    policy = ActionPolicyEngine.load(path)
    db = tmp_path / "security.db"
    runtime = RuntimeSecurity(policy, ApprovalStore(db), DelegationAuthority(b"x" * 32, path=db), OutcomeLedger(db))
    records = []

    class Audit:
        def append(self, event): records.append(event)

    effects = []
    def provider(request):
        effects.append(json.loads(request.content))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
    return path, policy, runtime, records, effects, provider, Audit


async def _client(build, live, upstream):
    path, policy, runtime, records, effects, provider, Audit = live
    app, deps, _, priv = build(roles={"agent-1": ["calculate_math"]}, upstream=upstream, audit=Audit())
    deps.action_policy = policy
    deps.runtime_security = runtime
    return app, deps, priv


def admin(priv, tenant=None):
    return {"Authorization": "Bearer " + make_token(priv, sub="portal-admin", scopes="mcp.admin", tenant=tenant)}


def call(arguments):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "calculate_math", "arguments": arguments}}


MCP = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}


@pytest.mark.asyncio
async def test_portal_narrows_policy_live_and_the_next_call_obeys_it(build, live):
    path, policy, runtime, records, effects, provider, _ = live
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app, deps, priv = await _client(build, live, upstream)
        agent = {"Authorization": "Bearer " + make_token(priv), **MCP}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert "error" not in (await client.post("/mcp", headers=agent, json=call({"workspace": "prod"}))).json()
            current = await client.get("/admin/security/action-policy", headers=admin(priv))
            assert current.status_code == 200 and current.json()["policy"] == document()
            narrowed = {"enabled": True, "version": "v2",
                        "bindings": {"calculate_math": {"static_action": "call", "resources": {"workspace": "workspace"}}},
                        "rules": [{"effect": "allow", "tenant": "default", "agent": "*", "tool": "calculate_math",
                                   "actions": ["call"], "resources": [{"workspace": "test"}]}]}
            put = await client.put("/admin/security/action-policy", headers=admin(priv), json=narrowed)
            assert put.status_code == 200 and put.json()["version"] == "v2"
            assert put.headers["cache-control"] == "no-store, no-cache" or "no-store" in put.headers["cache-control"]
            denied = await client.post("/mcp", headers=agent, json=call({"workspace": "prod"}))
            allowed = await client.post("/mcp", headers=agent, json=call({"workspace": "test"}))
    assert "error" in denied.json() and "error" not in allowed.json()
    assert [e["params"]["arguments"]["workspace"] for e in effects] == ["prod", "test"]  # the denied call never left
    assert json.loads(path.read_text()) == narrowed and path.with_name(path.name + ".previous").exists()
    assert runtime.policy is policy and policy.version == "v2"  # runtime security sees the same swapped object
    assert any(r.get("outcome") == "operator_replace_action_policy" and r["target"].startswith("v2:") for r in records)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["not_admin", "other_tenant", "unpinned_tool", "disabled", "extra_field", "invalid",
                                  "workflow_without_gate", "not_mutable", "signed"])
async def test_policy_replacement_refusals_leave_policy_unchanged(build, live, monkeypatch, case):
    path, policy, runtime, records, effects, provider, _ = live
    before = path.read_text()
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app, deps, priv = await _client(build, live, upstream)
        body = document()
        headers = admin(priv)
        if case == "not_admin": headers = {"Authorization": "Bearer " + make_token(priv)}
        if case == "other_tenant": body["rules"][0]["tenant"] = "*"
        if case == "unpinned_tool": body = document(tool="delete_everything")
        if case == "disabled": body["enabled"] = False
        if case == "extra_field": body["owner"] = "x"
        if case == "invalid": body["bindings"]["calculate_math"]["resources"] = {}
        if case == "workflow_without_gate": body = document(require_workflow_approval=True)
        if case == "not_mutable": monkeypatch.setenv("ACTION_POLICY_MUTABLE", "false")
        if case == "signed": monkeypatch.setenv("ACTION_POLICY_SIGNATURE_PATH", "/x/sig")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.put("/admin/security/action-policy", headers=headers, json=body)
    assert response.status_code in (400, 403, 409)
    assert path.read_text() == before and policy.version == "v1"
    assert not any(r.get("outcome") == "operator_replace_action_policy" for r in records)


@pytest.mark.asyncio
async def test_emergency_stop_blocks_the_next_call_fast_and_resume_undoes_it(build, live):
    """Phase 32: a stop takes effect on the very next call (timed) and can be undone."""
    import time
    path, policy, runtime, records, effects, provider, _ = live
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app, deps, priv = await _client(build, live, upstream)
        agent = {"Authorization": "Bearer " + make_token(priv), **MCP}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert "error" not in (await client.post("/mcp", headers=agent, json=call({"workspace": "prod"}))).json()
            started = time.perf_counter()
            stop = await client.post("/admin/security/containment", headers=admin(priv),
                                     json={"kind": "tool", "value": "calculate_math"})
            blocked = (await client.post("/mcp", headers=agent, json=call({"workspace": "prod"}))).json()
            elapsed = time.perf_counter() - started
            assert stop.json()["status"] == "containment_active" and "error" in blocked
            assert elapsed < 1.0                      # stop-to-block, including both HTTP round trips
            listed = (await client.get("/admin/security/containment", headers=admin(priv))).json()["active"]
            assert [(item["kind"], item["value"]) for item in listed] == [("tool", "calculate_math")]
            calls_before = len(effects)
            lift = await client.post("/admin/security/containment/lift", headers=admin(priv),
                                     json={"kind": "tool", "value": "calculate_math"})
            again = (await client.post("/mcp", headers=agent, json=call({"workspace": "prod"}))).json()
            assert lift.json()["status"] == "lifted" and "error" not in again and len(effects) == calls_before + 1
            # Stopping the whole tenant and resuming it works the same way.
            await client.post("/admin/security/containment", headers=admin(priv), json={"kind": "tenant", "value": "x"})
            assert "error" in (await client.post("/mcp", headers=agent, json=call({"workspace": "prod"}))).json()
            await client.post("/admin/security/containment/lift", headers=admin(priv), json={"kind": "tenant", "value": "x"})
            assert "error" not in (await client.post("/mcp", headers=agent, json=call({"workspace": "prod"}))).json()
