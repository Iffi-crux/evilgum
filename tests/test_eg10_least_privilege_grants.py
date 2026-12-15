"""EG-10: distinct resource-read, template and prompt grants; one decision for
discovery and use; tools without any possible grant are not discoverable.

Before EG-10 a role holding any tool could read every approved resource and
prompt. Now each needs its own grant, two roles are independent, removing a
grant takes effect on the next request, and the one-time migration makes the old
reach explicit for existing roles (no widening, no narrowing).
"""
import json

import httpx
import pytest

from interceptor import grants
from interceptor.action_policy import ActionPolicyEngine
from interceptor.schema_lock import SchemaLock
from tests.test_resources_prompts import FILES, README, SUMMARY, approve, observe, Session
from tests.test_resources_prompts import Upstream
from interceptor.mcp_transport import LEGACY_VERSION


async def gateway(build, roles, *, action_policy=None):
    upstream = Upstream()
    app, deps, _, priv = build(roles=roles, upstream=httpx.AsyncClient(transport=upstream.transport()),
                               action_policy=action_policy)
    approve(deps, prompts=[SUMMARY], resources=[README], templates=[FILES])
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway")
    return Session(client, priv, LEGACY_VERSION), deps, upstream, roles


async def observe_all(session):
    # Pins are observed by the agent holding every read grant.
    for method in ("resources/list", "resources/templates/list", "prompts/list"):
        assert "result" in (await session.rpc(method, sub="observer")).json()


async def listing(session, sub):
    out = {}
    for method, key in (("resources/list", "resources"), ("resources/templates/list", "resourceTemplates"),
                        ("prompts/list", "prompts")):
        out[method] = (await session.rpc(method, sub=sub)).json()["result"][key]
    return out


READS = [("resources/read", {"uri": README["uri"]}), ("resources/read", {"uri": "repo://files/notes"}),
         ("prompts/get", {"name": "summarize", "arguments": {"topic": "x"}})]
ALL_READS = ["resource:*", "resource-template:*", "prompt:*"]


@pytest.mark.asyncio
async def test_a_tool_role_no_longer_reads_every_approved_resource_or_prompt(build):
    session, deps, upstream, _ = await gateway(build, {"agent-1": ["http_post"], "observer": ALL_READS})
    await observe_all(session)
    assert await listing(session, "agent-1") == {"resources/list": [], "resources/templates/list": [],
                                                 "prompts/list": []}
    upstream.sent.clear()
    for method, params in READS:
        assert (await session.rpc(method, **params)).json()["error"]["code"] == -32003
    assert upstream.sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize("grant,visible,readable", [
    ("resource:repo://docs/readme", "resources/list", 0),
    ("resource-template:repo://files/{name}", "resources/templates/list", 1),
    ("prompt:summarize", "prompts/list", 2),
])
async def test_each_kind_is_granted_separately_for_listing_and_use(build, grant, visible, readable):
    session, deps, upstream, _ = await gateway(build, {"agent-1": [grant], "observer": ALL_READS})
    await observe_all(session)
    seen = await listing(session, "agent-1")
    assert [m for m, items in seen.items() if items] == [visible]
    for index, (method, params) in enumerate(READS):
        body = (await session.rpc(method, **params)).json()
        assert ("result" in body) == (index == readable), (grant, method, params, body)


@pytest.mark.asyncio
async def test_two_roles_are_independent_and_removal_is_immediate(build):
    roles = {"analyst": ["resource:repo://docs/readme"], "writer": ["prompt:summarize"], "observer": ALL_READS}
    session, deps, upstream, roles = await gateway(build, roles)
    await observe_all(session)
    assert "result" in (await session.rpc("resources/read", sub="analyst", uri=README["uri"])).json()
    assert "error" in (await session.rpc("resources/read", sub="writer", uri=README["uri"])).json()
    assert "result" in (await session.rpc("prompts/get", sub="writer", name="summarize",
                                          arguments={"topic": "x"})).json()
    assert "error" in (await session.rpc("prompts/get", sub="analyst", name="summarize",
                                         arguments={"topic": "x"})).json()
    roles["analyst"] = ["resource:repo://other"]          # narrowed
    upstream.sent.clear()
    assert (await session.rpc("resources/read", sub="analyst", uri=README["uri"])).json()["error"]["code"] == -32003
    assert (await listing(session, "analyst"))["resources/list"] == []
    assert upstream.methods() == ["resources/list", "resources/templates/list", "prompts/list"]


@pytest.mark.asyncio
async def test_a_read_grant_never_authorizes_a_tool(build):
    session, deps, upstream, _ = await gateway(build, {"agent-1": ["prompt:summarize", "resource:*"]})
    assert not grants.tool_allowed(["prompt:summarize"], "prompt:summarize")
    assert not grants.tool_allowed(["*"], "resource:x")
    assert grants.tool_allowed(["*"], "http_post")
    body = (await session.rpc("tools/call", name="prompt:summarize", arguments={})).json()
    assert body["error"]["code"] == -32003


@pytest.mark.asyncio
async def test_tools_without_any_possible_grant_are_not_discoverable(build):
    policy = ActionPolicyEngine({"enabled": True, "version": "eg10",
        "bindings": {"http_post": {"static_action": "call", "resources": {"tool": "=http_post"}},
                     "read_notes": {"static_action": "call", "resources": {"tool": "=read_notes"}}},
        "rules": [{"effect": "allow", "tenant": "default", "agent": "*", "tool": "read_notes", "actions": ["call"],
                   "resources": [{"tool": "read_notes"}]},
                  {"effect": "allow", "tenant": "default", "agent": "writer", "tool": "http_post",
                   "actions": ["call"], "resources": [{"tool": "http_post"}]}]})
    session, deps, upstream, _ = await gateway(build, {"reader": ["http_post", "read_notes"],
                                                       "writer": ["http_post", "read_notes"]},
                                               action_policy=policy)
    upstream.tools = [{"name": n, "description": "Test tool", "inputSchema": {}} for n in ("http_post", "read_notes")]
    from interceptor.schema_lock import compute_hash
    for tool in upstream.tools:
        deps.schema_lock.locks[tool["name"]] = compute_hash(tool)
    async def tools(sub):
        return [t["name"] for t in (await session.rpc("tools/list", sub=sub)).json()["result"]["tools"]]
    assert await tools("reader") == ["read_notes"]               # the write tool is closed for this caller
    assert await tools("writer") == ["http_post", "read_notes"]
    assert policy.may_allow("default", "reader", "http_post") is False
    assert policy.may_allow("default", "writer", "http_post") is True


def test_migration_makes_the_old_read_reach_explicit_exactly():
    lock = SchemaLock({}, prompts={"summarize": "a" * 64}, resources={"repo://docs/readme": "b" * 64})
    rows = [("t1", "agent-a", ["http_post"]), ("t1", "agent-b", []), ("t1", "agent-c", ["*"]),
            ("t1", "role:support", ["http_post", "prompt:summarize"]), ("t2", "agent-d", ["read_notes"])]
    updates, changes = grants.migrate_roles(rows, lock)
    assert updates == {("t1", "agent-a"): ["http_post", "resource:*", "prompt:*"],
                       ("t2", "agent-d"): ["read_notes", "resource:*", "prompt:*"]}
    assert [c["agent"] for c in changes] == ["agent-a", "agent-d"]
    assert changes[0]["before"] == ["http_post"] and changes[0]["added"] == ["resource:*", "prompt:*"]
    # Nothing approved: nothing to make explicit.
    assert grants.migrate_roles(rows, SchemaLock({})) == ({}, [])
    # Idempotent: a migrated role carries read grants and is left alone.
    again, _ = grants.migrate_roles([("t1", "agent-a", updates[("t1", "agent-a")])], lock)
    assert again == {}


@pytest.mark.asyncio
async def test_migration_on_the_role_store_runs_once_and_records_what_changed(tmp_path):
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from sqlalchemy.orm import sessionmaker
    from interceptor import admin
    engine = create_async_engine("sqlite+aiosqlite:///" + str(tmp_path / "admin.db").replace("\\", "/"))
    async with engine.begin() as conn:
        await conn.run_sync(admin.Base.metadata.create_all)
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        session.add(admin.RoleModel(tenant_id="t1", agent_id="agent-a", allowed_tools=["http_post"]))
        session.add(admin.RoleModel(tenant_id="t1", agent_id="agent-b", allowed_tools=["prompt:summarize"]))
        await session.commit()
    lock = SchemaLock({}, prompts={"summarize": "a" * 64})
    events = []

    class Audit:
        def append(self, event):
            events.append(event)

    record = tmp_path / "read-grants-migration.json"
    first = await admin.migrate_read_grants(lock, record, Audit(), session_factory=factory)
    assert first["changed"] == 1
    saved = json.loads(record.read_text())
    assert saved["version"] == grants.MIGRATION_VERSION
    assert saved["changes"] == [{"tenant": "t1", "agent": "agent-a", "before": ["http_post"],
                                 "after": ["http_post", "prompt:*"], "added": ["prompt:*"]}]
    assert events[-1]["outcome"] == "role_read_grants_migrated" and events[-1]["changed"] == 1
    async with factory() as session:
        assert (await session.get(admin.RoleModel, ("t1", "agent-a"))).allowed_tools == ["http_post", "prompt:*"]
        assert (await session.get(admin.RoleModel, ("t1", "agent-b"))).allowed_tools == ["prompt:summarize"]
        session.add(admin.RoleModel(tenant_id="t1", agent_id="agent-new", allowed_tools=["http_post"]))
        await session.commit()
    # Already migrated: a role written later for the new model is never widened.
    second = await admin.migrate_read_grants(lock, record, Audit(), session_factory=factory)
    assert second == {"changed": 0, "already": True}
    async with factory() as session:
        assert (await session.get(admin.RoleModel, ("t1", "agent-new"))).allowed_tools == ["http_post"]
    await engine.dispose()
