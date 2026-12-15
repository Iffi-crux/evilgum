"""EG-07: the workspace emergency stop covers every data-plane method.

A stop recorded through the operator API (the portal's "Emergency stop") must
refuse tools, prompts and resources, their listings and the protocol handshake,
for a tenant or an agent; survive a restart; be lifted by recovery
administration; cause zero new upstream calls once acknowledged; and leave one
terminal audit record per refusal (EG-16).
"""
import asyncio
import json

import httpx
import pytest

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.delegation import DelegationAuthority
from interceptor.outcomes import OutcomeLedger
from interceptor.runtime_security import RuntimeSecurity
from interceptor.mcp_transport import LEGACY_VERSION
from tests.conftest import make_token
from tests.test_resources_prompts import FILES, README, SUMMARY, Upstream, approve

TOOLS = ["http_post", "read_notes"]


class Upstream(Upstream):
    """The synthetic resources/prompts upstream, answering ping too."""

    def transport(self):
        inner = super().transport()

        async def handler(request):
            message = json.loads(request.content)
            if message.get("method") == "ping":
                self.sent.append(message)
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": {}})
            return await inner.handle_async_request(request)
        return httpx.MockTransport(handler)


class Audit:
    def __init__(self, on_append=None):
        self.records = []
        self.on_append = on_append

    def append(self, record):
        self.records.append(record)
        if self.on_append is not None:
            self.on_append(record)


def policy():
    return ActionPolicyEngine({"enabled": True, "version": "eg07",
        "bindings": {t: {"static_action": "call", "resources": {"tool": "=" + t}} for t in TOOLS},
        "rules": [{"effect": "allow", "tenant": "default", "agent": "*", "tool": t, "actions": ["call"],
                   "resources": [{"tool": t}]} for t in TOOLS]})


def runtime(path):
    return RuntimeSecurity(policy(), ApprovalStore(path), DelegationAuthority(b"x" * 32, path=path),
                           OutcomeLedger(path), provider="local-provider")


class Gateway:
    def __init__(self, build, path, *, upstream=None, audit=None, mode="enforce", reads=True):
        self.upstream = upstream or Upstream()
        self.upstream.tools = [{"name": t, "description": "Test tool", "inputSchema": {}} for t in TOOLS]
        self.audit = audit or Audit()
        grants = TOOLS + (["resource:*", "resource-template:*", "prompt:*"] if reads else [])
        app, deps, _, self.priv = build(
            roles={"agent-1": list(grants), "agent-2": list(grants)},
            upstream=httpx.AsyncClient(transport=self.upstream.transport()), audit=self.audit,
            cfg_overrides={"enforcement_mode": mode, "audit_required": True})
        self.deps = deps
        deps.runtime_security = runtime(path)
        deps.action_policy = deps.runtime_security.policy
        approve(deps, prompts=[SUMMARY], resources=[README], templates=[FILES])
        from interceptor.schema_lock import compute_hash
        for tool in self.upstream.tools:
            deps.schema_lock.locks[tool["name"]] = compute_hash(tool)
            deps.schema_lock.check(tool)
        for item, check in ((README, deps.schema_lock.check_resource), (FILES, deps.schema_lock.check_template),
                            (SUMMARY, deps.schema_lock.check_prompt)):
            check(item)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway")
        self.next = 1

    async def rpc(self, method, sub="agent-1", **params):
        self.next += 1
        body = {"jsonrpc": "2.0", "id": self.next, "method": method, "params": dict(params)}
        if method == "initialize":
            body["params"] = {"protocolVersion": LEGACY_VERSION, "capabilities": {},
                              "clientInfo": {"name": "t", "version": "1"}}
        headers = {"Authorization": "Bearer " + make_token(self.priv, sub=sub),
                   "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": LEGACY_VERSION}
        return await self.client.post("/mcp", json=body, headers=headers)

    def admin(self):
        return {"Authorization": "Bearer " + make_token(self.priv, sub="operator", scopes="mcp.admin")}

    async def stop(self, kind, value="default"):
        response = await self.client.post("/admin/security/containment", headers=self.admin(),
                                          json={"kind": kind, "value": value})
        assert response.status_code == 200, response.text
        return response.json()

    async def lift(self, kind, value="default"):
        response = await self.client.post("/admin/security/containment/lift", headers=self.admin(),
                                          json={"kind": kind, "value": value})
        assert response.status_code == 200, response.text
        return response.json()

    def terminals(self, start=0):
        return [r for r in self.audit.records[start:] if r.get("final")]


CALLS = [
    ("tools/call", {"name": "http_post", "arguments": {}}),
    ("tools/list", {}),
    ("resources/list", {}),
    ("resources/templates/list", {}),
    ("resources/read", {"uri": README["uri"]}),
    ("resources/read", {"uri": "repo://files/notes"}),
    ("prompts/list", {}),
    ("prompts/get", {"name": "summarize", "arguments": {"topic": "x"}}),
    ("initialize", {}),
    ("ping", {}),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["tenant", "agent"])
@pytest.mark.parametrize("method,params", CALLS)
async def test_principal_stop_refuses_every_method_with_no_upstream_call(build, tmp_path, kind, method, params):
    gw = Gateway(build, tmp_path / "rt.db")
    before = (await gw.rpc(method, **params)).json()
    assert "result" in before, before
    acknowledgement = await gw.stop(kind, "agent-1")
    assert acknowledgement["status"] == "containment_active" and acknowledgement["in_flight"] == 0
    sent, start = len(gw.upstream.sent), len(gw.audit.records)
    refused = await gw.rpc(method, **params)
    body = refused.json()
    assert refused.status_code == 200 and body["error"]["code"] == -32006, body
    assert "emergency stop" in body["error"]["message"].lower()
    assert len(gw.upstream.sent) == sent, "a covered upstream call was made after the stop"
    terminal = gw.terminals(start)
    assert len(terminal) == 1 and terminal[0]["final"] == "deny"
    assert terminal[0]["outcome"] == "deny_emergency_stop" and terminal[0]["reason_code"] == "emergency_stop"
    assert terminal[0]["stop"] == kind
    # The other agent is covered by a workspace stop only.
    other = (await gw.rpc(method, sub="agent-2", **params)).json()
    assert ("error" in other) == (kind == "tenant")


@pytest.mark.asyncio
async def test_tool_stop_hides_and_refuses_only_that_tool(build, tmp_path):
    gw = Gateway(build, tmp_path / "rt.db")
    await gw.stop("tool", "http_post")
    listed = (await gw.rpc("tools/list")).json()["result"]["tools"]
    assert [t["name"] for t in listed] == ["read_notes"]
    sent, start = len(gw.upstream.sent), len(gw.audit.records)
    body = (await gw.rpc("tools/call", name="http_post", arguments={})).json()
    assert body["error"]["code"] == -32006 and len(gw.upstream.sent) == sent
    terminal = gw.terminals(start)
    assert len(terminal) == 1 and terminal[0]["stop"] == "tool" and terminal[0]["tool"] == "http_post"
    assert "result" in (await gw.rpc("tools/call", name="read_notes", arguments={})).json()
    assert "result" in (await gw.rpc("resources/read", uri=README["uri"])).json()
    assert "result" in (await gw.rpc("prompts/get", name="summarize", arguments={"topic": "x"})).json()


@pytest.mark.asyncio
async def test_stop_survives_restart_and_resume_restores_service(build, tmp_path):
    path = tmp_path / "rt.db"
    gw = Gateway(build, path)
    await gw.stop("tenant")
    restarted = Gateway(build, path)          # a new process on the same durable store
    for method, params in CALLS:
        assert (await restarted.rpc(method, **params)).json()["error"]["code"] == -32006
    assert restarted.upstream.sent == []
    # Recovery administration is never covered by the stop.
    listing = await restarted.client.get("/admin/security/containment", headers=restarted.admin())
    assert listing.status_code == 200 and [s["kind"] for s in listing.json()["active"]] == ["tenant"]
    assert (await restarted.lift("tenant"))["status"] == "lifted"
    for method, params in CALLS:
        assert "result" in (await restarted.rpc(method, **params)).json(), method


@pytest.mark.asyncio
async def test_stop_recorded_during_checks_is_honoured_before_dispatch(build, tmp_path):
    path = tmp_path / "rt.db"
    holder = {}

    def stop_when_intent_is_recorded(record):
        if record.get("outcome") == "forward_intent":
            holder["gw"].deps.runtime_security.approvals.emergency_revoke("default", "tenant", "default")

    gw = Gateway(build, path, audit=Audit(stop_when_intent_is_recorded))
    holder["gw"] = gw
    for method, params in (("resources/read", {"uri": README["uri"]}), ("tools/list", {})):
        sent, start = len(gw.upstream.sent), len(gw.audit.records)
        body = (await gw.rpc(method, **params)).json()
        assert body["error"]["code"] == -32006
        assert len(gw.upstream.sent) == sent
        terminal = gw.terminals(start)
        assert len(terminal) == 1 and terminal[0]["outcome"] == "deny_emergency_stop"
        gw.deps.runtime_security.approvals.lift_emergency("default", "tenant", "default")


@pytest.mark.asyncio
async def test_in_flight_call_finishes_and_is_reported_in_the_acknowledgement(build, tmp_path):
    upstream = Upstream()
    entered, release = asyncio.Event(), asyncio.Event()
    inner = upstream.transport()

    async def slow(request):
        if json.loads(request.content).get("method") == "tools/call":
            entered.set()
            await release.wait()
        return await inner.handle_async_request(request)

    gw = Gateway(build, tmp_path / "rt.db", upstream=upstream)
    gw.client_upstream = None
    gw.deps.http_client = httpx.AsyncClient(transport=httpx.MockTransport(slow))
    call = asyncio.create_task(gw.rpc("tools/call", name="http_post", arguments={}))
    await asyncio.wait_for(entered.wait(), 5)
    acknowledgement = await gw.stop("tenant")
    assert acknowledgement["in_flight"] == 1
    sent = len(upstream.sent)
    assert (await gw.rpc("tools/call", name="read_notes", arguments={})).json()["error"]["code"] == -32006
    assert len(upstream.sent) == sent
    release.set()
    finished = (await asyncio.wait_for(call, 5)).json()
    assert "result" in finished                       # not interrupted: its effect may already exist
    assert gw.deps._emergency_in_flight.count("default") == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["shadow", "off"])
async def test_stop_applies_in_every_enforcement_mode(build, tmp_path, mode):
    gw = Gateway(build, tmp_path / "rt.db", mode=mode)
    gw.deps.runtime_security.approvals.emergency_revoke("default", "tenant", "default")
    for method, params in (("resources/read", {"uri": "repo://docs/readme"}), ("prompts/list", {}), ("tools/list", {})):
        body = (await gw.rpc(method, **params)).json()
        assert body["error"]["code"] == -32006
    assert gw.upstream.sent == []
    assert all(r["outcome"] == "deny_emergency_stop" for r in gw.terminals())


@pytest.mark.asyncio
async def test_unreadable_stop_store_fails_closed(build, tmp_path):
    gw = Gateway(build, tmp_path / "rt.db")

    def broken(*args, **kwargs):
        raise OSError("synthetic store failure")

    gw.deps.runtime_security.approvals.active_stop = broken
    response = await gw.rpc("resources/read", uri=README["uri"])
    assert response.status_code == 503 and gw.upstream.sent == []
    terminal = gw.terminals()
    assert len(terminal) == 1 and terminal[0]["final"] == "refused"
    assert terminal[0]["reason_code"] == "emergency_stop_unavailable"


@pytest.mark.asyncio
async def test_runtime_security_uses_the_same_decision(build, tmp_path):
    rt = runtime(tmp_path / "rt.db")
    rt.approvals.emergency_revoke("default", "tool", "http_post")
    from interceptor.auth import Principal
    principal = Principal(agent_id="agent-1", scopes=frozenset(), session_id="s", tenant_id="default")
    with pytest.raises(ValueError, match="emergency"):
        rt.before_dispatch(principal, {"params": {"name": "http_post", "arguments": {}}}, {}, Audit())
