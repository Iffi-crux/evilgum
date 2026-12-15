"""Per-tenant / per-agent token buckets with a higher global safety bucket,
invoked through a cached script (EVALSHA)."""
import json
import time

import fakeredis.aioredis
import pytest

from interceptor.rate_limiter import RedisTokenBucketRateLimiter


def scope(tenant, session):
    return json.dumps([tenant, session], separators=(",", ":"))


def limiter(**kw):
    kw.setdefault("tenant", (5, 0.0))
    kw.setdefault("agent", (3, 0.0))
    kw.setdefault("global_", (1000, 0.0))
    return RedisTokenBucketRateLimiter(100, 0.0, redis_client=fakeredis.aioredis.FakeRedis(decode_responses=True), **kw)


@pytest.mark.asyncio
async def test_one_tenant_exhausting_its_bucket_does_not_affect_another():
    rl = limiter()
    # Tenant A spreads its load across many sessions: its tenant bucket still binds.
    results = [await rl.consume(scope("acme", f"s{i}")) for i in range(8)]
    assert results == [True] * 5 + [False] * 3
    assert await rl.consume(scope("globex", "s0"))
    assert await rl.check(scope("acme", "fresh")) == -2          # denied by the tenant bucket


@pytest.mark.asyncio
async def test_tenant_comes_from_the_scope_id_or_the_caller():
    rl = limiter()
    for _ in range(5):
        assert await rl.consume("sess", tenant="acme")
    assert not await rl.consume(scope("acme", "other"))
    assert await rl.consume("unscoped-session")                  # default tenant


@pytest.mark.asyncio
async def test_agent_bucket_isolates_agents_of_one_tenant():
    rl = limiter(tenant=(100, 0.0))
    assert [await rl.consume(scope("acme", f"s{i}"), agent="bot") for i in range(4)] == [True] * 3 + [False]
    assert await rl.consume(scope("acme", "s9"), agent="other-bot")


@pytest.mark.asyncio
async def test_global_safety_bucket_still_applies_and_defaults_far_higher():
    rl = limiter(tenant=(100, 0.0), global_=(4, 0.0))
    allowed = [await rl.consume(scope(f"t{i}", "s")) for i in range(6)]
    assert allowed == [True] * 4 + [False] * 2
    default = RedisTokenBucketRateLimiter(100, 50.0, redis_client=fakeredis.aioredis.FakeRedis())
    assert default.global_bucket[0] >= 25 * default.capacity and default.tenant_bucket[0] > default.capacity


@pytest.mark.asyncio
async def test_a_denied_request_drains_no_bucket():
    rl = limiter(tenant=(2, 0.0))
    session = scope("acme", "s")
    assert await rl.consume(session) and await rl.consume(session)
    for _ in range(5):
        assert not await rl.consume(session)
    # Session and global buckets were not charged by the denials.
    level = await rl.redis.hget(f"rl:s:{session}", "tokens")
    assert float(level) == 98.0
    assert float(await rl.redis.hget("rl:g", "tokens")) == 998.0


@pytest.mark.asyncio
async def test_tenant_overrides_and_env_configuration(monkeypatch):
    monkeypatch.setenv("RATE_TENANT_CAPACITY", "7")
    monkeypatch.setenv("RATE_TENANT_REFILL", "0")
    monkeypatch.setenv("RATE_TENANT_OVERRIDES", json.dumps({"big": {"capacity": 50, "refill": 0}}))
    rl = RedisTokenBucketRateLimiter(1000, 0.0, redis_client=fakeredis.aioredis.FakeRedis(decode_responses=True))
    assert sum([await rl.consume(scope("small", f"s{i}")) for i in range(10)]) == 7
    assert sum([await rl.consume(scope("big", f"s{i}")) for i in range(10)]) == 10
    with pytest.raises(ValueError):
        RedisTokenBucketRateLimiter(1, 1.0, redis_client=fakeredis.aioredis.FakeRedis(), tenant=(0, 1.0))


@pytest.mark.asyncio
async def test_script_is_invoked_by_sha_and_reloaded_after_a_flush():
    rl = limiter()
    calls = []
    original_eval = rl.redis.eval

    async def no_eval(*a, **k):
        calls.append(a)
        return await original_eval(*a, **k)
    rl.redis.eval = no_eval
    assert await rl.consume(scope("acme", "s"))
    assert (await rl.redis.script_exists(rl._sha)) == [True]
    await rl.redis.script_flush()
    assert await rl.consume(scope("acme", "s"))
    assert not calls                                            # never full EVAL


@pytest.mark.asyncio
async def test_rate_limiter_throughput():
    rl = limiter(tenant=(100_000, 0.0), agent=(100_000, 0.0), global_=(100_000, 0.0))
    rl.capacity = 100_000
    started = time.perf_counter()
    for i in range(500):
        assert await rl.consume(scope("acme", "s"), agent="bot")
    assert (time.perf_counter() - started) / 500 < 0.01        # generous: fakeredis + Lua per call
