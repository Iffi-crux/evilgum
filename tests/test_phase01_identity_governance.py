import json
import time

import httpx
import pytest

from interceptor.identity_registry import IdentityDisabled, IdentityRegistry
from interceptor.auth import AuthError
from tests.conftest import make_token
from tests.test_runtime_security import runtime


def mcp_headers(token):
    return {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }


def upstream_client(calls):
    async def handler(request):
        calls.append({
            "authorization": request.headers.get("authorization"),
            "caller_secret": request.headers.get("x-caller-secret"),
            "body": json.loads(request.content),
        })
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"jsonrpc": "2.0", "id": 1, "result": {"tools": []}},
        )
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_offboarding_blocks_every_gateway_method_and_is_tenant_scoped(build, tmp_path):
    registry = IdentityRegistry(tmp_path / "security.db")
    calls = []
    upstream = upstream_client(calls)
    class Audit:
        def append(self, event): pass
    app, _, _, private_key = build(identity_registry=registry, audit=Audit())
    app.state.deps.http_client = upstream
    user = make_token(private_key, sub="worker", tenant="acme")
    same_name_other_tenant = make_token(private_key, sub="worker", tenant="other")
    admin = make_token(private_key, sub="operator", tenant="acme", scopes="mcp.admin")
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        allowed_headers = {**mcp_headers(user), "X-Caller-Secret": "must-not-leave-gateway"}
        allowed = await client.post("/mcp", headers=allowed_headers, json=message)
        assert allowed.status_code == 200
        offboard = await client.post(
            "/admin/security/identities/worker/offboard",
            headers={"Authorization": "Bearer " + admin},
        )
        assert offboard.status_code == 200
        for method in ("ping", "tools/list", "initialize"):
            denied = await client.post(
                "/mcp", headers=mcp_headers(user),
                json={"jsonrpc": "2.0", "id": 1, "method": method},
            )
            assert denied.status_code == 401
        other = await client.post("/mcp", headers=mcp_headers(same_name_other_tenant), json=message)
        assert other.status_code == 200
    await upstream.aclose()
    assert len(calls) == 2
    assert all(call["authorization"] is None and call["caller_secret"] is None for call in calls)
    with pytest.raises(IdentityDisabled, match="disabled"):
        IdentityRegistry(tmp_path / "security.db").authorize("acme", "worker", int(time.time()))


def test_reinstatement_requires_a_fresh_token_and_survives_restart(tmp_path):
    now = [100]
    path = tmp_path / "security.db"
    registry = IdentityRegistry(path, clock=lambda: now[0])
    registry.offboard("acme", "worker")
    with pytest.raises(IdentityDisabled, match="disabled"):
        IdentityRegistry(path).authorize("acme", "worker", 101)
    now[0] = 110
    registry.reinstate("acme", "worker")
    restarted = IdentityRegistry(path)
    with pytest.raises(IdentityDisabled, match="fresh"):
        restarted.authorize("acme", "worker", 110)
    restarted.authorize("acme", "worker", 111)


def test_hundred_identity_records_remain_isolated_after_restart(tmp_path):
    path = tmp_path / "security.db"
    registry = IdentityRegistry(path, clock=lambda: 100)
    for index in range(100):
        if index % 2 == 0:
            registry.offboard(f"tenant-{index % 5}", f"agent-{index}")
    restarted = IdentityRegistry(path)
    for index in range(100):
        coordinate = (f"tenant-{index % 5}", f"agent-{index}", 101)
        if index % 2 == 0:
            with pytest.raises(IdentityDisabled, match="disabled"):
                restarted.authorize(*coordinate)
        else:
            restarted.authorize(*coordinate)


def test_identity_tokens_require_issued_at_for_lifecycle_enforcement(build):
    _, deps, _, private_key = build()
    token = make_token(private_key, sub="worker", tenant="acme", omit=["iat"])
    with pytest.raises(AuthError, match="invalid or expired"):
        deps.verifier.verify(token)


@pytest.mark.asyncio
async def test_offboarding_revokes_existing_approval_and_delegation(build, runtime, tmp_path):
    registry = IdentityRegistry(tmp_path / "identity.db")
    class Audit:
        def append(self, event): pass
    app, deps, _, private_key = build(identity_registry=registry, audit=Audit())
    deps.runtime_security = runtime
    approval = runtime.approvals.issue(
        tenant="acme", agent="worker", tool="tool", action="write",
        resources={"resource": "one"}, arguments={}, approver="operator",
    )
    delegation = runtime.delegations.issue_root(
        tenant="acme", subject="worker", capabilities=["write"], session_id="s"
    )
    admin = make_token(private_key, sub="operator", tenant="acme", scopes="mcp.admin")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/admin/security/identities/worker/offboard",
            headers={"Authorization": "Bearer " + admin},
        )
    assert response.status_code == 200
    assert not runtime.approvals.consume(
        approval["token"], tenant="acme", agent="worker", tool="tool",
        action="write", resources={"resource": "one"}, arguments={}
    )[0]
    with pytest.raises(ValueError, match="subject revoked"):
        runtime.delegations.verify(delegation)


@pytest.mark.asyncio
async def test_identity_store_failure_denies_without_forwarding(build):
    class BrokenRegistry:
        def authorize(self, *args): raise OSError("synthetic storage failure")
    calls = []
    upstream = upstream_client(calls)
    app, _, _, private_key = build(identity_registry=BrokenRegistry())
    app.state.deps.http_client = upstream
    token = make_token(private_key, sub="worker", tenant="acme")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/mcp", headers=mcp_headers(token),
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
    await upstream.aclose()
    assert response.status_code == 503
    assert calls == []

