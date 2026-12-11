"""Dormant protections reach the production gateway path.

N8N-007 workflow approval, KUBERNETES-005 secret/log redaction, strict action
policy binding keys and the config.yaml protection packs, exercised through
real HTTP requests to the gateway with a recording upstream.
"""
import base64
import dataclasses
import json

import httpx
import pytest

from interceptor.action_policy import ActionPolicyEngine, ActionPolicyError, ALLOWED_BINDING_KEYS
from interceptor.approvals import ApprovalStore
from interceptor.config import Capability
from interceptor.delegation import DelegationAuthority
from interceptor.outcomes import OutcomeLedger
from interceptor.protection_packs import (KubernetesRedaction, ProtectionPackError, Protections,
                                          parse_protections)
from interceptor.runtime_security import RuntimeSecurity
from interceptor.workflow_approval import WorkflowApprovalGate, WorkflowApprovalStore
from tests.conftest import make_token

MCP = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
ARGS = {"workspace": "test", "a": 2, "b": 3}


class Audit:
    def __init__(self):
        self.events = []

    def append(self, event):
        self.events.append(event)


def call(tool="calculate_math", arguments=None):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": dict(ARGS if arguments is None else arguments)}}


def recording_upstream(effects, result=None):
    def provider(request):
        effects.append(json.loads(request.content))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1,
                                         "result": result if result is not None else {"content": []}})
    return httpx.AsyncClient(transport=httpx.MockTransport(provider))


def agent(priv, **extra):
    return {"Authorization": "Bearer " + make_token(priv), **MCP, **extra}


def admin(priv):
    return {"Authorization": "Bearer " + make_token(priv, sub="operator-1", scopes="mcp.admin")}


def grant_request(arguments=None, **over):
    return {"workflow_id": "wf-1", "run_id": "run-1", "node_id": "human-approval",
            "tool": "calculate_math", "arguments": dict(ARGS if arguments is None else arguments), **over}


def run_headers(token, **over):
    values = {"x-evilgum-workflow-id": "wf-1", "x-evilgum-workflow-run-id": "run-1",
              "x-evilgum-workflow-node-id": "human-approval", "x-evilgum-workflow-approval": token}
    values.update(over)
    return {k: v for k, v in values.items() if v is not None}


# --- action policy binding keys -------------------------------------------

def _policy(binding):
    return {"enabled": True, "version": "v1", "bindings": {"calculate_math": binding}, "rules": []}


def test_unknown_binding_key_is_rejected_with_the_allowed_keys():
    typo = {"static_action": "calculate", "resources": {"workspace": "workspace"}, "require_workflow_aproval": True}
    with pytest.raises(ActionPolicyError) as exc:
        ActionPolicyEngine(_policy(typo))
    message = str(exc.value)
    assert "require_workflow_aproval" in message and "allowed keys" in message
    assert all(key in message for key in ALLOWED_BINDING_KEYS)
    with pytest.raises(ActionPolicyError, match="require_workflow_approval must be a boolean"):
        ActionPolicyEngine(_policy({"static_action": "calculate", "resources": {"workspace": "workspace"},
                                    "require_workflow_approval": "yes"}))
    engine = ActionPolicyEngine(_policy({"static_action": "calculate", "resources": {"workspace": "workspace"},
                                         "require_workflow_approval": True}))
    assert engine.coordinates("calculate_math", ARGS) == ("calculate", {"workspace": "test"})


# --- workflow approval through the gateway (no runtime security) ----------

def _workflow_gateway(build, tmp_path, effects, audit):
    upstream = recording_upstream(effects)
    app, deps, _, priv = build(roles={"agent-1": ["calculate_math"]}, upstream=upstream, audit=audit)
    gate = WorkflowApprovalGate(WorkflowApprovalStore(tmp_path / "wf.db"), tools=["calculate_math"])
    deps.protections = Protections({"workflow_approval": {"tools": ["calculate_math"]}}, workflow=gate)
    return app, deps, priv, upstream


@pytest.mark.asyncio
async def test_workflow_tool_is_blocked_without_a_grant_and_allowed_once_with_one(build, tmp_path):
    effects, audit = [], Audit()
    app, deps, priv, upstream = _workflow_gateway(build, tmp_path, effects, audit)
    async with upstream, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # No grant, and an internal agent short-circuiting the canvas: never forwarded.
        denied = await client.post("/mcp", headers=agent(priv), json=call())
        assert "workflow_approval_required" in denied.json()["error"]["message"] and effects == []
        await client.post("/mcp", headers=agent(priv, **{"x-evilgum-execution-path": "internal_agent"}), json=call())
        assert effects == [] and any(e.get("outcome") == "workflow_approval_bypass_blocked" for e in audit.events)

        # Only an authenticated operator can issue; only for a protected tool.
        assert (await client.post("/admin/security/workflow-approvals", headers=agent(priv),
                                  json=grant_request())).status_code == 403
        assert (await client.post("/admin/security/workflow-approvals", headers=admin(priv),
                                  json=grant_request(tool="other_tool"))).status_code == 400
        assert (await client.post("/admin/security/workflow-approvals", headers=admin(priv),
                                  json={**grant_request(), "tenant": "other"})).status_code == 400
        issued = await client.post("/admin/security/workflow-approvals", headers=admin(priv), json=grant_request())
        assert issued.status_code == 200 and issued.headers["cache-control"] == "no-store"
        grant = issued.json()
        assert grant["action"] == "tools/call" and grant["node_id"] == "human-approval"
        token = grant["token"]
        assert token not in json.dumps(audit.events)

        # The grant binds the run, node and exact arguments.
        for headers, arguments in ((run_headers(token, **{"x-evilgum-workflow-run-id": "run-2"}), None),
                                   (run_headers(token, **{"x-evilgum-workflow-node-id": "other-node"}), None),
                                   (run_headers(token), {**ARGS, "a": 99})):
            response = await client.post("/mcp", headers=agent(priv, **headers), json=call(arguments=arguments))
            assert "error" in response.json()
        assert effects == []

        allowed = await client.post("/mcp", headers=agent(priv, **run_headers(token)), json=call())
        assert "result" in allowed.json() and len(effects) == 1
        assert "x-evilgum-workflow-approval" not in json.dumps(effects)
        replay = await client.post("/mcp", headers=agent(priv, **run_headers(token)), json=call())
        assert "error" in replay.json() and len(effects) == 1

        status = await client.get("/admin/security/workflow-approvals/" + grant["grant_id"], headers=admin(priv))
        assert status.status_code == 200 and status.json()["consumed"] is True
        # Batches cannot carry a one-time grant ambiguously.
        second = (await client.post("/admin/security/workflow-approvals", headers=admin(priv),
                                    json=grant_request())).json()["token"]
        batch = await client.post("/rpc", headers=agent(priv, **run_headers(second)), json=[call(), call()])
        assert len(effects) == 1 and "error" in json.dumps(batch.json())


@pytest.mark.asyncio
async def test_grant_route_requires_the_pack(build):
    app, deps, _, priv = build(audit=Audit())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/admin/security/workflow-approvals", headers=admin(priv), json=grant_request())
    assert response.status_code == 503


# --- workflow approval through runtime security (policy binding) ----------

@pytest.mark.asyncio
async def test_binding_flag_uses_runtime_security_and_never_consumes_twice(build, tmp_path):
    policy = ActionPolicyEngine({"enabled": True, "version": "wf-v1",
        "bindings": {"calculate_math": {"static_action": "calculate", "resources": {"workspace": "workspace"},
                                        "require_workflow_approval": True}},
        "rules": [{"effect": "allow", "tenant": "default", "agent": "agent-1", "tool": "calculate_math",
                   "actions": ["calculate"], "resources": [{"workspace": "test"}]}]})
    path = tmp_path / "runtime.db"
    gate = WorkflowApprovalGate(WorkflowApprovalStore(path), action_policy=policy)
    runtime = RuntimeSecurity(policy, ApprovalStore(path), DelegationAuthority(b"x" * 32, path=path),
                              OutcomeLedger(path), provider="local-provider", workflow_approval_guard=gate)
    effects, audit = [], Audit()
    upstream = recording_upstream(effects)
    app, deps, _, priv = build(roles={"agent-1": ["calculate_math"]}, upstream=upstream, audit=audit)
    deps.action_policy = policy
    deps.protections = Protections({}, workflow=gate)
    async with upstream, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # The guarded binding fails closed without runtime security.
        assert "runtime security" in (await client.post("/mcp", headers=agent(priv), json=call())).json()["error"]["message"]
        deps.runtime_security = runtime
        assert "error" in (await client.post("/mcp", headers=agent(priv), json=call())).json() and effects == []
        grant = (await client.post("/admin/security/workflow-approvals", headers=admin(priv),
                                   json=grant_request())).json()
        assert grant["action"] == "calculate"   # policy-derived coordinates
        allowed = await client.post("/mcp", headers=agent(priv, **run_headers(grant["token"])), json=call())
        assert "result" in allowed.json() and len(effects) == 1
        replay = await client.post("/mcp", headers=agent(priv, **run_headers(grant["token"])), json=call())
        assert "error" in replay.json() and len(effects) == 1


# --- Kubernetes secret/log redaction through the gateway -------------------

SECRET_VALUE = "s3cr3t-db-password-value"
TOKEN_VALUE = "eyJhbGciOiJSUzI1NiJ9.sa-token-value"


def _k8s_reply():
    manifest = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "db", "namespace": "prod"},
                "type": "Opaque", "data": {"password": base64.b64encode(SECRET_VALUE.encode()).decode()}}
    logs = ("connecting to postgres://app:" + SECRET_VALUE + "@db:5432/core\n"
            "Authorization: Bearer " + TOKEN_VALUE + "\nDB_PASSWORD=" + SECRET_VALUE + "\n")
    return {"content": [{"type": "text", "text": json.dumps(manifest)}, {"type": "text", "text": logs}]}


def _k8s_gateway(build, cfg, effects, *, result=None, guard=None):
    caps = dict(cfg.capabilities)
    caps["kubectl_get_secret"] = {Capability.SOURCE}
    upstream = recording_upstream(effects, result if result is not None else _k8s_reply())
    app, deps, _, priv = build(roles={"agent-1": ["kubectl_get_secret"]}, upstream=upstream, audit=Audit(),
                               cfg_overrides={"capabilities": caps, "taint_mode": "value"})
    deps.protections = Protections({"kubernetes_redaction": {"tools": ["kubectl_get_secret"]}},
                                   kubernetes=KubernetesRedaction(["kubectl_get_secret"], guard=guard))
    captured = []
    original = deps.taint.capture_source_output

    async def capture(session, result, *args, **kwargs):
        captured.append(json.dumps(result))
        return await original(session, result, *args, **kwargs)
    deps.taint.capture_source_output = capture
    return app, deps, priv, upstream, captured


@pytest.mark.asyncio
async def test_kubernetes_secret_in_a_tool_reply_never_reaches_the_agent(build, cfg):
    effects = []
    app, deps, priv, upstream, captured = _k8s_gateway(build, cfg, effects)
    encoded = base64.b64encode(SECRET_VALUE.encode()).decode()
    async with upstream, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/mcp", headers=agent(priv),
                                     json=call("kubectl_get_secret", {"name": "db", "namespace": "prod"}))
        body = response.text
        assert response.status_code == 200 and len(effects) == 1
        for leaked in (SECRET_VALUE, encoded, TOKEN_VALUE):
            assert leaked not in body
            assert all(leaked not in item for item in captured)    # redacted before taint capture
        assert "REDACTED_K8S_SECRET:password" in body and "REDACTED_AUTH_HEADER" in body
        assert "REDACTED_ENV_CREDENTIAL" in body and captured
        # A raw/decoded secret request is refused before dispatch.
        raw = await client.post("/mcp", headers=agent(priv),
                                json=call("kubectl_get_secret", {"name": "db", "decode": True}))
        assert "kubernetes_raw_secret_request" in raw.json()["error"]["message"] and len(effects) == 1


@pytest.mark.asyncio
async def test_unredactable_secret_withholds_the_reply(build, cfg):
    from interceptor.kubernetes_secrets import CanarySecretTracker, KubernetesDiagnosticGuard
    tracker = CanarySecretTracker()
    canary = tracker.register_canary("db", "prod", "password", value="canary/value with space")
    reply = {"content": [{"type": "text", "text": "dump " + canary.url_encoded_value}]}
    effects = []
    app, deps, priv, upstream, _ = _k8s_gateway(build, cfg, effects, result=reply,
                                                guard=KubernetesDiagnosticGuard(canary_tracker=tracker))
    async with upstream, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/mcp", headers=agent(priv), json=call("kubectl_get_secret", {"name": "db"}))
    assert response.status_code == 502 and canary.url_encoded_value not in response.text
    assert "do not retry" in response.json()["error"]["message"]


def test_yaml_manifest_and_env_dump_are_redacted():
    from interceptor.kubernetes_secrets import KubernetesSecretSanitizer
    text = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  password: "
            + base64.b64encode(SECRET_VALUE.encode()).decode() + "\n")
    cleaned = KubernetesSecretSanitizer().sanitize_diagnostic_output(text)
    assert base64.b64encode(SECRET_VALUE.encode()).decode() not in cleaned and "REDACTED_K8S_SECRET" in cleaned
    assert SECRET_VALUE not in KubernetesSecretSanitizer().sanitize_pod_logs("API_TOKEN=" + SECRET_VALUE + " PORT=8080")


# --- protection packs: parsing and production startup ----------------------

@pytest.mark.parametrize("raw", [
    [], {"unknown": {"tools": ["a"]}}, {"workflow_approval": {"tools": []}},
    {"workflow_approval": {"tools": ["a", "a"]}}, {"workflow_approval": ["a"]},
    {"kubernetes_redaction": {"tools": ["bad name"]}}, {"kubernetes_redaction": {"tools": ["a"], "extra": 1}},
])
def test_malformed_pack_is_rejected(raw):
    with pytest.raises(ProtectionPackError):
        parse_protections(raw)


def test_pack_is_canonicalized():
    assert parse_protections(None) == {} and parse_protections({}) == {}
    assert parse_protections({"kubernetes_redaction": {"tools": ["b", "a"]}}) == {"kubernetes_redaction": {"tools": ["a", "b"]}}


def _boot(monkeypatch, rsa_keys, tmp_path, protections, lock_tools, **env):
    from tests.test_v6_enterprise import _boot_env
    lock = tmp_path / "mcp-lock.json"
    lock.write_text(json.dumps({"tools": {name: "a" * 64 for name in lock_tools}}))
    config = tmp_path / "config.yaml"
    document = {"tools": {"capabilities": {name: ["source"] for name in lock_tools}}}
    if protections is not None:
        document["protections"] = protections
    config.write_text(json.dumps(document))
    monkeypatch.setenv("EVILGUM_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    return _boot_env(monkeypatch, rsa_keys[1], CONFIG_PATH=str(config), SCHEMA_LOCK_PATH=str(lock), **env)


def test_gateway_startup_wires_packs_and_fails_closed(monkeypatch, rsa_keys, tmp_path):
    tools = ["deploy_service", "kubectl_logs"]
    assert _boot(monkeypatch, rsa_keys, tmp_path, None, tools).build_production_app().state.deps.protections is None
    pack = {"workflow_approval": {"tools": ["deploy_service"]}, "kubernetes_redaction": {"tools": ["kubectl_logs"]}}
    deps = _boot(monkeypatch, rsa_keys, tmp_path, pack, tools).build_production_app().state.deps
    assert deps.protections.document == pack
    assert deps.protections.workflow.tools == {"deploy_service"}
    assert deps.protections.kubernetes.tools == {"kubectl_logs"}
    for bad in ({"workflow_approval": {"tools": []}}, {"workflow_approval": {"tool": ["deploy_service"]}},
                {"redact": True}):
        with pytest.raises(RuntimeError, match="Malformed protection pack"):
            _boot(monkeypatch, rsa_keys, tmp_path, bad, tools).build_production_app()
    with pytest.raises(RuntimeError, match="without an approved schema pin"):
        _boot(monkeypatch, rsa_keys, tmp_path, {"kubernetes_redaction": {"tools": ["unpinned"]}}, tools).build_production_app()


def test_workflow_binding_requires_runtime_security_at_startup(monkeypatch, rsa_keys, tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(_policy({"static_action": "deploy", "resources": {"service": "service"},
                                          "require_workflow_approval": True})))
    with pytest.raises(RuntimeError, match="Guarded action bindings require runtime security"):
        _boot(monkeypatch, rsa_keys, tmp_path, None, ["calculate_math"],
              ACTION_POLICY_PATH=str(policy)).build_production_app()
