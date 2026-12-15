"""EG-25: experimental stateful upstream sessions distinguish creation outcomes.

Every initialization ends in exactly one of: created (active), not created
(the upstream answered and established nothing), created and confirmed closed,
created but cleanup pending (orphaned), or ambiguous (the outcome is unknown).
Only the ambiguous case blocks the identity until an operator resolves it; a
confirmed close or a definite non-creation clears the journal so a new
initialize may proceed. An ambiguous creation is never replayed, in memory or
across a restart. Synthetic data only; the upstream is an in-process fake.
"""
import json
from collections import defaultdict

import httpx
import pytest

from interceptor import audit_schema
from interceptor.audit import AuditLog
from interceptor.upstream_session_store import UpstreamSessionStore
from interceptor.upstream_sessions import (
    SessionClosedAfterFailure, SessionCleanupPending, SessionNotCreated, SessionUnavailable,
    UpstreamSessions,
)
from tests.conftest import make_token

SCOPE = ("customer", "agent", "key")
KEY = b"k" * 32
HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}
PING = {"jsonrpc": "2.0", "id": 2, "method": "ping"}


def store_at(tmp_path):
    return UpstreamSessionStore(tmp_path / "sessions.db", KEY, "upstream")


async def nothing(sid):
    return None


# ---- manager: outcomes are distinguishable -------------------------------------

@pytest.mark.asyncio
async def test_ambiguous_creation_is_not_replayed_even_without_a_journal():
    manager = UpstreamSessions()
    sent = []
    async def lost(sid, creating):
        sent.append(creating)
        raise ConnectionError("synthetic: response lost")
    with pytest.raises(ConnectionError):
        await manager.request(SCOPE, initialize=True, send=lost, close=nothing)
    with pytest.raises(SessionUnavailable) as blocked:
        await manager.request(SCOPE, initialize=True, send=lost, close=nothing)
    assert blocked.value.outcome == "ambiguous"
    assert sent == [True]
    assert manager.status() == {"active": 0, "ambiguous": 1, "orphaned": 0}


@pytest.mark.asyncio
async def test_confirmed_close_after_failed_creation_allows_recovery_across_restart(tmp_path):
    store = store_at(tmp_path)
    manager = UpstreamSessions(store=store)
    async def closed_after_failure(sid, creating):
        raise SessionClosedAfterFailure()
    with pytest.raises(SessionUnavailable) as failed:
        await manager.request(SCOPE, initialize=True, send=closed_after_failure, close=nothing)
    assert failed.value.outcome == "closed"
    assert store.get(SCOPE) is None
    restarted = UpstreamSessions(store=store_at(tmp_path))
    async def create(sid, creating):
        assert sid is None and creating
        return "initialized", "sid-2"
    assert await restarted.request(SCOPE, initialize=True, send=create, close=nothing) == "initialized"
    assert store.get(SCOPE)["state"] == "active"
    assert restarted.status() == {"active": 1, "ambiguous": 0, "orphaned": 0}


@pytest.mark.asyncio
async def test_definite_non_creation_clears_the_journal(tmp_path):
    store = store_at(tmp_path)
    manager = UpstreamSessions(store=store)
    async def rejected(sid, creating):
        raise SessionNotCreated()
    with pytest.raises(SessionUnavailable) as failed:
        await manager.request(SCOPE, initialize=True, send=rejected, close=nothing)
    assert failed.value.outcome == "not_created" and store.get(SCOPE) is None
    async def no_session(sid, creating):
        return {"result": {}}, None
    with pytest.raises(SessionUnavailable) as missing:
        await manager.request(SCOPE, initialize=True, send=no_session, close=nothing)
    assert missing.value.outcome == "not_created" and store.get(SCOPE) is None
    assert manager.status() == {"active": 0, "ambiguous": 0, "orphaned": 0}


@pytest.mark.asyncio
async def test_orphaned_session_is_closed_before_a_new_creation_after_restart(tmp_path):
    manager = UpstreamSessions(store=store_at(tmp_path))
    async def pending(sid, creating):
        raise SessionCleanupPending("orphan-sid")
    with pytest.raises(SessionUnavailable) as failed:
        await manager.request(SCOPE, initialize=True, send=pending, close=nothing)
    assert failed.value.outcome == "cleanup_pending"
    assert manager.status() == {"active": 0, "ambiguous": 0, "orphaned": 1}

    restarted = UpstreamSessions(store=store_at(tmp_path))
    order = []
    async def close_fails(sid):
        order.append(("close", sid))
        raise RuntimeError("synthetic: upstream unavailable")
    async def create(sid, creating):
        order.append(("create", sid))
        return {}, "fresh-sid"
    with pytest.raises(RuntimeError):
        await restarted.request(SCOPE, initialize=True, send=create, close=close_fails)
    assert order == [("close", "orphan-sid")]            # unconfirmed close: nothing created
    assert store_at(tmp_path).get(SCOPE)["state"] == "orphaned"
    async def close_ok(sid):
        order.append(("close", sid))
    await restarted.request(SCOPE, initialize=True, send=create, close=close_ok)
    assert order[1:] == [("close", "orphan-sid"), ("create", None)]
    assert store_at(tmp_path).get(SCOPE)["session"] == "fresh-sid"


@pytest.mark.asyncio
async def test_status_after_restart_reports_each_state(tmp_path):
    store = store_at(tmp_path)
    manager = UpstreamSessions(store=store)
    async def create(sid, creating): return {}, "active-sid"
    async def lost(sid, creating): raise TimeoutError("synthetic")
    async def pending(sid, creating): raise SessionCleanupPending("orphan-sid")
    await manager.request(("t", "a", "1"), initialize=True, send=create, close=nothing)
    with pytest.raises(TimeoutError):
        await manager.request(("t", "a", "2"), initialize=True, send=lost, close=nothing)
    with pytest.raises(SessionUnavailable):
        await manager.request(("t", "a", "3"), initialize=True, send=pending, close=nothing)
    restarted = UpstreamSessions(store=store_at(tmp_path))
    assert restarted.status() == {"active": 1, "ambiguous": 1, "orphaned": 1}
    # Reap closes what is closable; the ambiguous creation stays for the operator.
    assert await restarted.reap(nothing, all_sessions=True) == 1
    assert restarted.status() == {"active": 0, "ambiguous": 1, "orphaned": 0}


# ---- gateway: the experimental path through the proxy --------------------------

class StatefulUpstream:
    """Scripted 2025-11-25 stateful upstream."""

    def __init__(self, init_responses, delete_status=204):
        self.init_responses = list(init_responses)
        self.delete_status = delete_status
        self.calls = []

    def transport(self):
        def handler(request):
            if request.method == "DELETE":
                self.calls.append(("DELETE", request.headers.get("mcp-session-id")))
                return httpx.Response(self.delete_status)
            message = json.loads(request.content)
            self.calls.append((message["method"], request.headers.get("mcp-session-id")))
            if message["method"] == "initialize":
                kind, sid = self.init_responses.pop(0)
                if kind == "timeout":
                    raise httpx.ReadTimeout("synthetic timeout", request=request)
                headers = {"MCP-Session-Id": sid} if sid else {}
                if kind == "error":
                    return httpx.Response(200, headers=headers, json={"jsonrpc": "2.0", "id": message["id"],
                        "error": {"code": -32603, "message": "synthetic initialization failure"}})
                return httpx.Response(200, headers=headers, json={"jsonrpc": "2.0", "id": message["id"],
                    "result": {"protocolVersion": "2025-11-25", "capabilities": {}}})
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": {}})
        return httpx.MockTransport(handler)


async def gateway(build, tmp_path, upstream, audit=None):
    client = httpx.AsyncClient(transport=upstream.transport())
    overrides = {"audit_required": True} if audit is not None else None
    app, deps, _, priv = build(upstream=client, audit=audit, cfg_overrides=overrides)
    deps.upstream_sessions = UpstreamSessions(store=store_at(tmp_path))
    return app, deps, priv, client


async def send(app, priv, body, tenant="customer-a"):
    headers = {**HEADERS, "Authorization": "Bearer " + make_token(priv, tenant=tenant)}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        return await client.post("/mcp", json=body, headers=headers)


def terminal_reasons(path):
    grouped = defaultdict(list)
    for line in open(path, encoding="utf-8"):
        if line.strip():
            event = json.loads(line)["event"]
            grouped[event.get("correlation_id")].append(event)
    out = []
    for group in grouped.values():
        finals = [e for e in group if e.get("final") is not None]
        assert len(finals) <= 1
        if finals:
            out.append((finals[0]["final"], finals[0].get("reason_code")))
    return out


@pytest.mark.asyncio
async def test_gateway_recovers_after_confirmed_close_of_a_failed_creation(build, tmp_path):
    up = StatefulUpstream([("error", "sid-1"), ("ok", "sid-2")])
    audit = AuditLog(str(tmp_path / "audit.log.jsonl"))
    app, deps, priv, client = await gateway(build, tmp_path, up, audit)
    first = await send(app, priv, INIT)
    second = await send(app, priv, INIT)
    ping = await send(app, priv, PING)
    await client.aclose()
    audit.close()
    assert first.status_code == 502 and "sid-1" not in first.text
    assert second.status_code == 200 and ping.status_code == 200
    assert up.calls == [("initialize", None), ("DELETE", "sid-1"), ("initialize", None), ("ping", "sid-2")]
    assert deps.upstream_sessions.status() == {"active": 1, "ambiguous": 0, "orphaned": 0}
    reasons = terminal_reasons(tmp_path / "audit.log.jsonl")
    assert ("error", "upstream_session_closed") in reasons
    assert "upstream_session_closed" in audit_schema.TERMINAL_REASON_CODES


@pytest.mark.asyncio
async def test_gateway_closes_an_orphan_before_creating_after_restart(build, tmp_path):
    up = StatefulUpstream([("error", "sid-1"), ("ok", "sid-2")], delete_status=500)
    app, deps, priv, client = await gateway(build, tmp_path, up)
    first = await send(app, priv, INIT)
    assert first.status_code == 502
    assert deps.upstream_sessions.status() == {"active": 0, "ambiguous": 0, "orphaned": 1}
    # Restart, and the upstream accepts deletes again.
    deps.upstream_sessions = UpstreamSessions(store=store_at(tmp_path))
    up.delete_status = 204
    second = await send(app, priv, INIT)
    await client.aclose()
    assert second.status_code == 200
    assert up.calls == [("initialize", None), ("DELETE", "sid-1"),     # unconfirmed close
                        ("DELETE", "sid-1"), ("initialize", None)]     # confirmed close, then create
    assert deps.upstream_sessions.status() == {"active": 1, "ambiguous": 0, "orphaned": 0}


@pytest.mark.asyncio
async def test_gateway_never_replays_an_ambiguous_creation_and_names_it(build, tmp_path):
    up = StatefulUpstream([("timeout", None), ("ok", "sid-2")])
    audit = AuditLog(str(tmp_path / "audit.log.jsonl"))
    app, deps, priv, client = await gateway(build, tmp_path, up, audit)
    assert (await send(app, priv, INIT)).status_code == 502
    deps.upstream_sessions = UpstreamSessions(store=store_at(tmp_path))     # restart
    blocked = await send(app, priv, INIT)
    await client.aclose()
    audit.close()
    assert blocked.status_code == 502
    assert up.calls == [("initialize", None)]
    assert deps.upstream_sessions.status() == {"active": 0, "ambiguous": 1, "orphaned": 0}
    reasons = terminal_reasons(tmp_path / "audit.log.jsonl")
    assert reasons == [("error", "upstream_session_ambiguous"), ("refused", "upstream_session_ambiguous")]


@pytest.mark.asyncio
async def test_other_identity_without_a_session_gets_a_typed_refusal(build, tmp_path):
    up = StatefulUpstream([("ok", "sid-1")])
    audit = AuditLog(str(tmp_path / "audit.log.jsonl"))
    app, deps, priv, client = await gateway(build, tmp_path, up, audit)
    assert (await send(app, priv, INIT)).status_code == 200
    denied = await send(app, priv, PING, tenant="customer-b")
    await client.aclose()
    audit.close()
    assert denied.status_code == 502 and "sid-1" not in denied.text
    assert up.calls == [("initialize", None)]
    assert ("refused", "upstream_session_unavailable") in terminal_reasons(tmp_path / "audit.log.jsonl")
