"""HTTP requests traverse the gateway; a fake provider records actual dispatch."""
import json
from datetime import timedelta
import httpx
import pytest
from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.delegation import DelegationAuthority
from interceptor.outcomes import OutcomeLedger
from interceptor.runtime_security import RuntimeSecurity
from interceptor.coverage import GatewayAttestor, CoverageLedger
from tests.conftest import make_token


@pytest.fixture
def runtime(tmp_path):
    policy = ActionPolicyEngine({"enabled": True, "version": "integration-v1",
        "bindings": {"calculate_math": {"static_action": "calculate", "resources": {"workspace": "workspace"},
            "require_approval": True, "require_delegation": True}},
        "rules": [{"effect": "allow", "tenant": "default", "agent": "agent-1", "tool": "calculate_math",
            "actions": ["calculate"], "resources": [{"workspace": "test"}]}]})
    path = tmp_path / "runtime.db"
    return RuntimeSecurity(policy, ApprovalStore(path), DelegationAuthority(b'x'*32, path=path), OutcomeLedger(path),
        attestor=GatewayAttestor(b'y'*32), provider="local-provider")


def credentials(runtime, arguments):
    approval = runtime.approvals.issue(tenant="default", agent="agent-1", tool="calculate_math", action="calculate",
        resources={"workspace": "test"}, arguments=arguments, approver="local-test-operator")
    delegation = runtime.delegations.issue_root(tenant="default", subject="agent-1", capabilities=["calculate"],session_id="sess-1")
    return {"x-evilgum-approval": approval["token"], "x-evilgum-delegation": delegation}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["success_replay", "changed_args", "missing", "revoked", "wrong_subject", "wrong_tenant", "wrong_session", "store_failure", "timeout", "audit_failure", "batch", "missing_runtime", "emergency_revoke", "outcome_store_failure"])
async def test_gateway_dispatch_boundary(build, runtime, case):
    effects, records = [], []
    def provider(request):
        effects.append(json.loads(request.content))
        assert "x-evilgum-approval" not in request.headers
        assert "x-evilgum-delegation" not in request.headers
        assert "authorization" not in request.headers
        observed=CoverageLedger(runtime.attestor)
        payload=json.loads(request.content)
        event=observed.observe_provider_call(provider="local-provider",event_id="provider-1",tenant="default",agent="agent-1",
            tool="calculate_math",action="calculate",resources={"workspace":"test"},arguments=payload["params"]["arguments"],
            attestation=request.headers.get("x-evilgum-attestation"))
        assert event["coverage"]=="PROTECTED"
        observed.close()
        if case == "timeout":
            raise httpx.ReadTimeout("synthetic timeout after side effect")
        if case == "outcome_store_failure":
            runtime.outcomes.path = str(runtime.outcomes.path) + "/missing.db"
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})

    class Audit:
        def append(self, event):
            if case == "audit_failure": raise OSError("synthetic unavailable audit")
            records.append(event)

    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app, deps, _, priv = build(roles={"agent-1": ["calculate_math"]}, upstream=upstream, audit=Audit())
        deps.action_policy = runtime.policy
        deps.runtime_security = runtime
        arguments = {"workspace": "test", "a": 2, "b": 3}
        headers = credentials(runtime, arguments)
        headers.update({"Authorization": "Bearer " + make_token(priv),
            "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"})
        if case == "changed_args": arguments["a"] = 99
        if case == "missing": headers.pop("x-evilgum-approval")
        if case == "revoked": runtime.delegations.revoke(headers["x-evilgum-delegation"])
        if case == "wrong_session": headers["Authorization"]="Bearer "+make_token(priv,sid="other-session")
        if case == "missing_runtime": deps.runtime_security = None
        if case == "emergency_revoke": runtime.approvals.emergency_revoke("default", "agent", "agent-1")
        if case in {"wrong_subject", "wrong_tenant"}:
            headers["x-evilgum-delegation"] = runtime.delegations.issue_root(
                tenant="other" if case == "wrong_tenant" else "default",
                subject="other" if case == "wrong_subject" else "agent-1", capabilities=["calculate"],session_id="sess-1")
        if case == "store_failure": runtime.approvals.path = str(runtime.approvals.path) + "/missing.db"
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "calculate_math", "arguments": arguments}}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/rpc" if case == "batch" else "/mcp", headers=headers,
                                         json=[payload, payload] if case == "batch" else payload)
            if case == "outcome_store_failure":
                assert response.status_code == 503 and len(effects) == 1
                assert "do not automatically retry" in response.json()["error"]["message"]
            elif case in {"success_replay", "timeout"}:
                assert len(effects) == 1
                intent = next(r for r in records if r["outcome"] == "authorized_intent")
                assert json.loads(intent["detail"])["action"] == "calculate"
                assert runtime.outcomes.get(intent["intent_id"])["state"] == ("UNKNOWN" if case == "timeout" else "ACCEPTED")
                if case == "success_replay": assert "error" not in response.json()
                replay = await client.post("/mcp", headers=headers, json=payload)
                assert "error" in replay.json() and len(effects) == 1
            else:
                assert "error" in response.json()
                if case in {"missing", "revoked", "wrong_subject", "wrong_tenant", "wrong_session", "emergency_revoke"}:
                    assert response.json()["id"] == payload["id"]
                assert effects == []


def test_delegation_restart_preserves_ancestor_revocation(tmp_path):
    path = tmp_path / "delegations.db"
    first = DelegationAuthority(b'x'*32, path=path)
    root = first.issue_root(tenant="t", subject="parent", capabilities=["read"])
    child = first.delegate(root, subject="child", capabilities=["read"])
    second = DelegationAuthority(b'x'*32, path=path)
    assert second.verify(child)["sub"] == "child"
    first.revoke(root)
    with pytest.raises(ValueError, match="revoked"):
        second.verify(child)
    with pytest.raises(ValueError, match="revoked"):
        DelegationAuthority(b'x'*32, path=path).verify(root)


def test_approval_exact_expiry_is_denied(tmp_path):
    store = ApprovalStore(tmp_path / "a.db", clock=lambda: 100)
    coords = dict(tenant="t", agent="a", tool="tool", action="write", resources={"r": "x"}, arguments={})
    approval = store.issue(**coords, approver="operator", ttl_seconds=1)
    store.clock = lambda: 101
    assert not store.consume(approval["token"], **coords)[0]


@pytest.mark.asyncio
async def test_official_mcp_sdk_approval_through_real_loopback(build, runtime):
    from mcp import ClientSession
    from mcp.server.fastmcp import FastMCP
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared.exceptions import McpError
    from interceptor.schema_lock import compute_hash
    from tests.test_mcp_transport import serve
    backend = FastMCP("runtime-test", stateless_http=True, json_response=True)
    effects = []
    @backend.tool()
    def calculate_math(workspace: str, a: int, b: int) -> int:
        """Synthetic action; record execution without touching external systems."""
        effects.append((workspace,a,b))
        return a+b
    pins={t.name:compute_hash(t.model_dump(by_alias=True,exclude_none=True)) for t in await backend.list_tools()}
    async with serve(backend.streamable_http_app()) as url:
        async with httpx.AsyncClient(timeout=5) as upstream:
            app,deps,_,priv=build(roles={"agent-1":["calculate_math"]},upstream=upstream,schema_locks=pins,
                cfg_overrides={"upstream_url":url+"/mcp"})
            class Audit:
                def append(self,event): pass
            deps.audit=Audit(); deps.action_policy=runtime.policy; deps.runtime_security=runtime
            arguments={"workspace":"test","a":2,"b":3}
            headers=credentials(runtime,arguments)
            headers["Authorization"]="Bearer "+make_token(priv)
            async with serve(app) as gateway:
                async with httpx.AsyncClient(headers=headers,timeout=5) as client:
                    async with streamable_http_client(gateway+"/mcp",http_client=client) as (read,write,_):
                        async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=5)) as session:
                            await session.initialize()
                            await session.list_tools()
                            result=await session.call_tool("calculate_math",arguments)
                            assert not result.isError and result.content[0].text=="5"
                            with pytest.raises(McpError):
                                await session.call_tool("calculate_math",arguments)
            assert effects==[("test",2,3)]
