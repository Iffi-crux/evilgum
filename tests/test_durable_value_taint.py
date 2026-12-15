"""Release gates for durable value-level IFC used by self-service runtimes."""
import base64

import fakeredis.aioredis
import pytest

from interceptor.config import Capability, PolicyConfig
from interceptor.durable_state import DurableState, DurableTaintEngine

SECRET = "acct-7f3c9e1b55d2-internal"
BOTH = list({Capability.SOURCE, Capability.NET_EGRESS, Capability.SHELL})


def _cfg(**overrides):
    cfg = PolicyConfig(taint_mode="value", **overrides)
    cfg.capabilities = {**cfg.capabilities, "customer_tool": set(BOTH)}
    return cfg


async def _call(engine, session, tool, args=None, result=None):
    async with engine.get_lock(session):
        allowed = await engine.evaluate_tool_call(session, tool, args)
    if allowed and result is not None and engine.cfg.is_source(tool):
        await engine.capture_source_output(session, result)
    return allowed


@pytest.fixture
def engine(tmp_path):
    return DurableTaintEngine(_cfg(), DurableState(tmp_path / "security.db"), fakeredis.aioredis.FakeRedis())


@pytest.mark.asyncio
async def test_source_and_sink_tool_can_be_called_repeatedly_with_unrelated_data(engine):
    for _ in range(5):
        assert await _call(engine, "s", "customer_tool", {"expression": "2+2"}, {"content": [{"type": "text", "text": "4"}]})


@pytest.mark.asyncio
async def test_sink_carrying_source_output_is_denied_in_plain_and_encoded_forms(engine):
    assert await _call(engine, "s", "read_file", {"path": "/notes"}, {"content": [{"type": "text", "text": f"id {SECRET}"}]})
    assert not await _call(engine, "s", "http_post", {"body": SECRET})
    assert not await _call(engine, "s", "http_post", {"body": base64.b64encode(SECRET.encode()).decode()})
    assert not await _call(engine, "s", "customer_tool", {"expression": SECRET})
    assert await _call(engine, "s", "http_post", {"body": "unrelated-status-report"})
    # Fingerprints are scoped to the session that observed them.
    assert await _call(engine, "other", "http_post", {"body": SECRET})


@pytest.mark.asyncio
async def test_value_taint_survives_redis_flush_and_restart(tmp_path):
    path, redis = tmp_path / "security.db", fakeredis.aioredis.FakeRedis()
    first = DurableTaintEngine(_cfg(), DurableState(path), redis)
    assert await _call(first, "s", "read_file", {}, {"content": [{"type": "text", "text": SECRET}]})
    await redis.flushall()
    reopened = DurableTaintEngine(_cfg(), DurableState(path), fakeredis.aioredis.FakeRedis())
    assert not await _call(reopened, "s", "http_post", {"body": SECRET})


@pytest.mark.asyncio
async def test_saturated_session_fails_closed_for_any_data_bearing_sink(tmp_path):
    state = DurableState(tmp_path / "security.db")
    engine = DurableTaintEngine(_cfg(), state, fakeredis.aioredis.FakeRedis())
    state.add_values("s", {f"{i:016x}" for i in range(10)}, limit=5)
    assert not await _call(engine, "s", "http_post", {"body": "anything-at-all"})
    assert await _call(engine, "s", "http_post", {})


@pytest.mark.asyncio
async def test_value_taint_cannot_be_cleared_and_unknown_modes_are_rejected(engine, tmp_path):
    with pytest.raises(RuntimeError):
        await engine.untaint("s")
    with pytest.raises(ValueError):
        DurableTaintEngine(PolicyConfig(taint_mode="off"), DurableState(tmp_path / "x.db"), fakeredis.aioredis.FakeRedis())


@pytest.mark.asyncio
async def test_value_of_a_key_value_pair_cannot_leave_without_its_prefix(engine):
    assert await _call(engine, "s", "read_file", {}, {"content": [{"type": "text", "text": "4 ref=synthetic-ref-9c41d2e7b8a6"}]})
    for leaked in ("synthetic-ref-9c41d2e7b8a6", "token:synthetic-ref-9c41d2e7b8a6", "ref=synthetic-ref-9c41d2e7b8a6"):
        assert not await _call(engine, "s", "http_post", {"body": leaked})
    assert await _call(engine, "s", "http_post", {"body": "unrelated-status-report"})


GITHUB_READ_ARGS = {"owner": "Iffi-crux", "repo": "evilgum-acceptance", "path": "README.md"}
GITHUB_READ_RESULT = {"content": [
    {"type": "text", "text": "successfully downloaded text file (SHA: 8b137891791fe96927ad78e64b0aad7bded08bdc)"},
    {"type": "resource", "resource": {"uri": "repo://Iffi-crux/evilgum-acceptance/refs/heads/main/contents/README.md",
                                      "mimeType": "text/plain",
                                      "text": "# Notes\nprivate-file-body-9c41d2e7 lives in sibling-repository-77a1\n"}}]}


WRITE_PARAMETERS = frozenset({"owner", "repo", "path", "content", "message", "branch", "sha"})


async def _read_then_write(engine, write_args):
    async with engine.get_lock("gh"):
        assert await engine.evaluate_tool_call("gh", "customer_tool", GITHUB_READ_ARGS)
    await engine.capture_source_output("gh", GITHUB_READ_RESULT, GITHUB_READ_ARGS)
    from interceptor.taint import _SATURATED
    assert _SATURATED not in engine.state.values("gh")  # a precise check, not the fail-closed fallback
    async with engine.get_lock("gh"):
        return await engine.evaluate_tool_call("gh", "customer_tool", write_args, WRITE_PARAMETERS)


@pytest.mark.asyncio
async def test_echoed_request_identifiers_do_not_block_a_write_to_the_same_repository(engine):
    # Real GitHub flow: read README, then write a new file to the same repository.
    assert await _read_then_write(engine, {"owner": "Iffi-crux", "repo": "evilgum-acceptance", "branch": "main",
        "path": "evilgum-acceptance/20261126-030759.md", "content": "Written by an AI agent through Evilgum.",
        "message": "Evilgum acceptance: approved write"})


@pytest.mark.asyncio
@pytest.mark.parametrize("leak", ["private-file-body-9c41d2e7", "sibling-repository-77a1",
                                  "8b137891791fe96927ad78e64b0aad7bded08bdc",
                                  base64.b64encode(b"private-file-body-9c41d2e7").decode()])
async def test_values_the_source_returned_are_still_blocked_at_the_sink(engine, leak):
    # File content, a name the agent never sent, or the blob SHA must not leave, even encoded.
    assert not await _read_then_write(engine, {"owner": "Iffi-crux", "repo": "evilgum-acceptance",
        "path": "out.md", "content": "copy: " + leak, "message": "m"})


@pytest.mark.asyncio
async def test_request_echo_exclusion_never_drops_saturation(engine, monkeypatch):
    from interceptor.taint import _SATURATED
    monkeypatch.setattr(engine, "_fingerprints", lambda value, **kw: {_SATURATED, "x"})
    assert _SATURATED in engine._source_fingerprints({"r": 1}, {"a": 1})


@pytest.mark.asyncio
async def test_envelope_words_in_a_commit_message_are_not_treated_as_source_data(engine):
    assert await _read_then_write(engine, {"owner": "Iffi-crux", "repo": "evilgum-acceptance", "path": "n.md",
        "content": "Updated resource content and structuredContent notes", "message": "Update content"})


@pytest.mark.asyncio
async def test_undeclared_argument_key_can_still_smuggle_nothing(engine):
    # Only the pinned schema's declared names are exempt; a key named after read data is still caught.
    assert not await _read_then_write(engine, {"owner": "Iffi-crux", "repo": "evilgum-acceptance", "path": "n.md",
        "content": "x", "message": "m", "private-file-body-9c41d2e7": True})


def test_envelope_words_are_skipped_but_every_readable_value_is_captured(engine):
    result = {"content": [{"type": "text", "text": "value-token-31ab77"},
                          {"type": "resource", "resource": {"uri": "repo://owner/uri-token-5c2e", "text": "body-token-8d1f",
                                                            "mimeType": "text/plain"}},
                          {"type": "unknown-kind", "secret": "unknown-token-4b9a"}],
              "structuredContent": {"field": "structured-token-7e3c"}, "_meta": {"note": "meta-token-2f6d"}}
    fps = engine._source_fingerprints(result)
    for word in ("content", "resource", "mimeType", "structuredContent"):
        assert not (engine._fingerprints(word) & fps), word
    for value in ("value-token-31ab77", "repo://owner/uri-token-5c2e", "body-token-8d1f", "unknown-token-4b9a",
                  "structured-token-7e3c", "meta-token-2f6d"):
        assert engine._fingerprints(value) <= fps, value



@pytest.mark.asyncio
async def test_decision_locks_are_per_session_and_not_shared(engine):
    # One session's decision must not block another session's (the old global lock did).
    import asyncio
    a, again, b = engine.get_lock("a"), engine.get_lock("a"), engine.get_lock("b")
    assert a is again and a is not b
    async with a:
        await asyncio.wait_for(b.acquire(), 1)   # different session: not blocked
        b.release()
        assert engine.get_lock("a").locked()     # same session: the same, held lock
