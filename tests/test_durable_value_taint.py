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
