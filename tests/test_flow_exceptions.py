"""Customer-approved flow exceptions for value-level IFC.

A rule {sink_tool, sink_argument, source_tool} lets values from source_tool's
output appear in exactly one top-level argument of sink_tool. Everything else
(other arguments, other sources, unknown provenance, cross-argument windows,
saturation) still blocks.
"""
import json
import sqlite3

import fakeredis.aioredis
import pytest

from interceptor.config import Capability, PolicyConfig, load_flow_exceptions, load_policy
from interceptor.durable_state import DurableState, DurableTaintEngine
from interceptor.flow_exceptions import (BUILTIN_TEMPLATES, FlowException, applicable_templates, exceptable,
                                         parse_rules)
from interceptor.taint import _SATURATED, TaintEngine

ALL = {Capability.SOURCE, Capability.NET_EGRESS, Capability.STATE_WRITE}
SHA = "8b137891791fe96927ad78e64b0aad7bded08bdc"
BODY = "private-file-body-9c41d2e7"
READ_ARGS = {"owner": "acme-labs", "repo": "ledger-sync", "path": "README.md"}
READ_RESULT = {"content": [
    {"type": "text", "text": f"successfully downloaded text file (SHA: {SHA})"},
    {"type": "resource", "resource": {"uri": "repo://acme-labs/ledger-sync/refs/heads/main/contents/README.md",
                                      "mimeType": "text/plain", "text": f"# Notes\n{BODY} lives here\n"}}]}
STRING = {"type": "string"}
WRITE_SCHEMA = {name: dict(STRING) for name in ("owner", "repo", "path", "content", "message", "branch", "sha")}
WRITE_PARAMETERS = frozenset(WRITE_SCHEMA)
SHA_RULE = FlowException("create_or_update_file", "sha", "get_file_contents")


def _cfg(rules=(), **extra):
    cfg = PolicyConfig(taint_mode="value", **extra)
    cfg.capabilities = {**cfg.capabilities, **{name: set(ALL) for name in (
        "get_file_contents", "create_or_update_file", "delete_file", "read_email", "lookup", "update_record")}}
    cfg.flow_exceptions = tuple(rules)
    return cfg


def _engine(kind, tmp_path, rules=(SHA_RULE,)):
    cfg = _cfg(rules)
    if kind == "durable":
        return DurableTaintEngine(cfg, DurableState(tmp_path / "security.db"), fakeredis.aioredis.FakeRedis())
    return TaintEngine(cfg, fakeredis.aioredis.FakeRedis(decode_responses=True))


@pytest.fixture(params=["durable", "redis"])
def kind(request):
    return request.param


async def _read(engine, session="gh", tool="get_file_contents", result=READ_RESULT, args=READ_ARGS):
    async with engine.get_lock(session):
        assert await engine.evaluate_tool_call(session, tool, args, frozenset(args))
    await engine.capture_source_output(session, result, args, source_tool=tool)


async def _write(engine, args, *, session="gh", tool="create_or_update_file", schema=WRITE_SCHEMA, uses=None):
    async with engine.get_lock(session):
        return await engine.evaluate_tool_call(session, tool, args, frozenset(schema),
                                               parameter_schemas=schema,
                                               exception_uses=uses if uses is not None else [])


def _update(**over):
    return {"owner": "acme-labs", "repo": "ledger-sync", "path": "README.md", "branch": "main",
            "message": "Update notes", "content": "# Notes\nrewritten by the agent\n", "sha": SHA, **over}


@pytest.mark.asyncio
async def test_read_then_update_with_returned_sha_is_allowed_only_with_the_rule(kind, tmp_path):
    without = _engine(kind, tmp_path / "a", rules=())
    await _read(without)
    assert not await _write(without, _update())
    engine = _engine(kind, tmp_path / "b")
    await _read(engine)
    uses = []
    assert await _write(engine, _update(), uses=uses)
    assert uses == [SHA_RULE]


@pytest.mark.asyncio
async def test_file_content_copied_into_another_argument_is_still_blocked(kind, tmp_path):
    engine = _engine(kind, tmp_path)
    await _read(engine)
    assert not await _write(engine, _update(content=f"copy of {BODY}"))
    assert not await _write(engine, _update(message=f"sha was {SHA}"))   # the allowed value, but elsewhere
    assert not await _write(engine, _update(**{BODY: "x"}))               # undeclared key named after read data


@pytest.mark.asyncio
async def test_file_content_cannot_leave_through_the_excepted_argument(kind, tmp_path):
    # The template only excepts git object ids; arbitrary read data in `sha` blocks.
    engine = _engine(kind, tmp_path)
    await _read(engine)
    assert not await _write(engine, _update(sha=BODY))
    assert not await _write(engine, _update(sha=f"{SHA} {BODY}"))


@pytest.mark.asyncio
async def test_sha_from_a_different_source_tool_is_blocked(kind, tmp_path):
    engine = _engine(kind, tmp_path)
    email = {"content": [{"type": "text", "text": f"please use {SHA}"}]}
    await _read(engine, tool="read_email", result=email, args={})
    assert not await _write(engine, _update())
    # Seen from both the allowed source and another one: still blocked.
    await _read(engine)
    assert not await _write(engine, _update())


@pytest.mark.asyncio
async def test_values_of_unknown_provenance_block(kind, tmp_path):
    engine = _engine(kind, tmp_path)
    await engine.capture_source_output("gh", READ_RESULT, READ_ARGS)   # caller recorded no source
    assert not await _write(engine, _update())


@pytest.mark.asyncio
async def test_legacy_redis_session_without_provenance_blocks(tmp_path):
    engine = _engine("redis", tmp_path)
    fps = engine._source_fingerprints(READ_RESULT, READ_ARGS)
    await engine.redis.sadd("tvals:gh", *fps)                           # written before provenance existed
    await engine.capture_source_output("gh", READ_RESULT, READ_ARGS, source_tool="get_file_contents")
    assert not await _write(engine, _update())
    await engine.untaint("gh")
    assert not await engine.redis.keys("tvals:gh*")


@pytest.mark.asyncio
async def test_saturated_session_ignores_exceptions(kind, tmp_path):
    engine = _engine(kind, tmp_path)
    await _read(engine)
    if kind == "durable":
        engine.state.add_values("gh", {_SATURATED}, source="get_file_contents")
    else:
        await engine.redis.sadd("tvals:gh", _SATURATED)
        await engine.redis.sadd("tvals:gh:src:get_file_contents", _SATURATED)
    assert not await _write(engine, _update())


@pytest.mark.asyncio
async def test_joined_window_spanning_an_excepted_argument_still_blocks(kind, tmp_path):
    # `ref` is a bounded parameter excepted for values from `lookup`. A secret
    # from read_email is rebuilt by pairing the allowed ref with a suffix in
    # the next argument; neither argument alone matches, the window does.
    rule = FlowException("update_record", "ref", "lookup")
    engine = _engine(kind, tmp_path, rules=(rule,))
    schema = {"ref": {"type": "string", "maxLength": 64}, "note": {"type": "string"}}
    await _read(engine, tool="lookup", result={"content": [{"type": "text", "text": "record ref-77aa31"}]}, args={})
    await _read(engine, tool="read_email", result={"content": [{"type": "text", "text": "token ref-77aa31-k9secretz"}]},
                args={})
    assert await _write(engine, {"ref": "ref-77aa31", "note": "status updated"}, tool="update_record", schema=schema)
    assert not await _write(engine, {"ref": "ref-77aa31", "note": "-k9secretz"}, tool="update_record", schema=schema)


@pytest.mark.asyncio
async def test_rule_on_an_unbounded_parameter_is_never_applied_at_runtime(kind, tmp_path):
    rule = FlowException("update_record", "note", "lookup")
    engine = _engine(kind, tmp_path, rules=(rule,))
    await _read(engine, tool="lookup", result={"content": [{"type": "text", "text": "record ref-77aa31"}]}, args={})
    schema = {"note": {"type": "string"}}
    assert not await _write(engine, {"note": "ref-77aa31"}, tool="update_record", schema=schema)
    # No pinned schema supplied: no exception either.
    async with engine.get_lock("gh"):
        assert not await engine.evaluate_tool_call("gh", "update_record", {"note": "ref-77aa31"}, frozenset({"note"}))


def test_guard_accepts_only_bounded_strings_and_templates():
    rule = FlowException("update_record", "ref", "lookup")
    assert exceptable(rule, {"properties": {"ref": {"type": "string", "maxLength": 256}}})[0]
    assert exceptable(rule, {"properties": {"ref": {"type": "string", "pattern": "^[a-z0-9-]+$"}}})[0]
    assert exceptable(rule, {"properties": {"ref": {"type": "string", "enum": ["a", "b"]}}})[0]
    for prop in ({"type": "string"}, {"type": "string", "maxLength": 257}, {"type": "object", "maxLength": 5},
                 {"type": ["string", "null"], "maxLength": 5}, {"type": "string", "maxLength": True}):
        assert not exceptable(rule, {"properties": {"ref": prop}})[0], prop
    assert not exceptable(rule, {"properties": {}})[0]
    assert exceptable(SHA_RULE, {"properties": {"sha": {"type": "string"}}})[0]
    assert not exceptable(FlowException("push_files", "files", "get_file_contents"),
                          {"properties": {"files": {"type": "string"}}})[0]
    assert {t.rule for t in applicable_templates(["get_file_contents", "create_or_update_file"])} == {SHA_RULE}
    assert all(t.rule.sink_tool != "push_files" for t in BUILTIN_TEMPLATES)


@pytest.mark.parametrize("raw", [
    {"sink_tool": "a", "sink_argument": "b", "source_tool": "c"},
    [{"sink_tool": "a", "sink_argument": "b"}],
    [{"sink_tool": "a", "sink_argument": "b", "source_tool": "c", "extra": 1}],
    [{"sink_tool": "*", "sink_argument": "b", "source_tool": "c"}],
    [{"sink_tool": "a", "sink_argument": "b.c d", "source_tool": "c"}],
    [{"sink_tool": "a", "sink_argument": 1, "source_tool": "c"}],
    [{"sink_tool": "a", "sink_argument": "b", "source_tool": "c"}] * 2,
])
def test_malformed_rules_are_rejected(raw):
    with pytest.raises(ValueError):
        parse_rules(raw)


def test_rules_require_value_mode_and_classified_tools():
    rules = [SHA_RULE.as_dict()]
    assert load_flow_exceptions(rules, _cfg()) == (SHA_RULE,)
    with pytest.raises(ValueError):
        load_flow_exceptions(rules, PolicyConfig(taint_mode="coarse"))
    with pytest.raises(ValueError):   # tools the policy does not classify
        load_flow_exceptions(rules, PolicyConfig(taint_mode="value"))


def _write_config(tmp_path, rules):
    path = tmp_path / "config.yaml"
    path.write_text(json.dumps({"tools": {"capabilities": {
        "get_file_contents": ["source", "net_egress"], "create_or_update_file": ["source", "net_egress"]}},
        "taint": {"flow_exceptions": rules}}))
    return path


def test_load_policy_reads_rules_and_rejects_malformed_ones(tmp_path, monkeypatch):
    monkeypatch.setenv("TAINT_MODE", "value")
    assert load_policy(str(_write_config(tmp_path, [SHA_RULE.as_dict()]))).flow_exceptions == (SHA_RULE,)
    with pytest.raises(ValueError):
        load_policy(str(_write_config(tmp_path, [{"sink_tool": "create_or_update_file", "sink_argument": "sha"}])))


def _boot(monkeypatch, rsa_keys, tmp_path, rules, lock_tools):
    from tests.test_v6_enterprise import _boot_env
    lock = tmp_path / "mcp-lock.json"
    lock.write_text(json.dumps({"tools": {name: "a" * 64 for name in lock_tools}}))
    monkeypatch.setenv("EVILGUM_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    return _boot_env(monkeypatch, rsa_keys[1], CONFIG_PATH=str(_write_config(tmp_path, rules)),
                     SCHEMA_LOCK_PATH=str(lock), TAINT_MODE="value")


def test_gateway_startup_fails_closed_on_malformed_or_unpinned_rules(monkeypatch, rsa_keys, tmp_path):
    both = ["get_file_contents", "create_or_update_file"]
    mod = _boot(monkeypatch, rsa_keys, tmp_path, [{**SHA_RULE.as_dict(), "sink_argument": "*"}], both)
    with pytest.raises(ValueError):
        mod.build_production_app()
    mod = _boot(monkeypatch, rsa_keys, tmp_path, [SHA_RULE.as_dict()], ["create_or_update_file"])
    with pytest.raises(RuntimeError):
        mod.build_production_app()
    mod = _boot(monkeypatch, rsa_keys, tmp_path, [SHA_RULE.as_dict()], both)
    app = mod.build_production_app()
    assert app.state.deps.taint.cfg.flow_exceptions == (SHA_RULE,)


def test_taint_value_migration_is_idempotent_and_marks_old_rows_unknown(tmp_path):
    path = tmp_path / "security.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE taint_values (scope TEXT NOT NULL, fp TEXT NOT NULL, PRIMARY KEY (scope, fp))")
    db.executemany("INSERT INTO taint_values VALUES (?, ?)", [("s", "aaaa"), ("s", "bbbb")])
    db.commit(); db.close()
    for _ in range(3):
        state = DurableState(path)
    assert state.values("s") == {"aaaa", "bbbb"}
    assert state.value_sources("s", ["aaaa"]) == {"aaaa": {None}}
    state.add_values("s", {"aaaa"}, source="get_file_contents")
    state.add_values("s", {"aaaa"}, source="get_file_contents")   # no duplicate row
    state.add_values("s", {"aaaa"})                               # unknown again: no duplicate either
    DurableState(path)
    assert state.value_sources("s", ["aaaa", "cccc"]) == {"aaaa": {None, "get_file_contents"}, "cccc": {None}}
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM taint_values").fetchone()[0] == 3
        assert [r[1] for r in db.execute("PRAGMA table_info(taint_values)")] == ["scope", "fp", "source"]


@pytest.mark.asyncio
async def test_gateway_audits_the_exception_without_values(build):
    from starlette.testclient import TestClient
    from interceptor.schema_lock import compute_hash
    from tests.conftest import FakeUpstream, make_token

    tools = [{"name": "get_file_contents", "description": "Get file contents", "inputSchema": {
                 "type": "object", "properties": {k: dict(STRING) for k in READ_ARGS}}},
             {"name": "create_or_update_file", "description": "Create or update a file", "inputSchema": {
                 "type": "object", "properties": WRITE_SCHEMA}}]

    class Audit:
        def __init__(self):
            self.entries = []

        def append(self, entry):
            self.entries.append(json.loads(json.dumps(entry)))

    def upstream(req):
        name = (req.get("params") or {}).get("name")
        return {"jsonrpc": "2.0", "id": req.get("id"),
                "result": READ_RESULT if name == "get_file_contents" else {"content": [{"type": "text", "text": "ok"}]}}

    audit = Audit()
    cfg = _cfg((SHA_RULE,))
    app, deps, up, priv = build(roles={"agent-1": ["get_file_contents", "create_or_update_file"]},
                                upstream=FakeUpstream(upstream), audit=audit,
                                schema_locks={t["name"]: compute_hash(t) for t in tools},
                                cfg_overrides={"taint_mode": "value", "capabilities": cfg.capabilities,
                                               "flow_exceptions": cfg.flow_exceptions})
    for tool in tools:
        assert deps.schema_lock.check(tool).ok
    token = make_token(priv, sub="agent-1", sid="fx1")
    headers = {"authorization": f"Bearer {token}"}

    def call(i, name, arguments):
        return client.post("/rpc", headers=headers, json={"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                                          "params": {"name": name, "arguments": arguments}}).json()

    with TestClient(app) as client:
        assert "error" not in call(1, "get_file_contents", READ_ARGS)
        assert "error" not in call(2, "create_or_update_file", _update())
        assert call(3, "create_or_update_file", _update(content=BODY))["error"]["code"] == -32001
    granted = [e for e in audit.entries if e.get("outcome") == "allow_flow_exception"]
    # EG-16: every record of a request carries its correlation id (an opaque random value).
    assert all(isinstance(e.pop("correlation_id", None), str) for e in granted)
    assert granted == [{"outcome": "allow_flow_exception", "tenant": "default", "agent": "agent-1",
                        "session": "fx1", "tool": "create_or_update_file", "rules": [SHA_RULE.as_dict()]}]
    assert SHA not in json.dumps(audit.entries) and BODY not in json.dumps(audit.entries)
