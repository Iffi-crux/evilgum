"""
Distributed token-bucket rate limiter.

Every request is checked against several buckets in ONE atomic Lua script:

  session   capacity / refill_rate given to the constructor (per tenant-scoped
            session id, as before);
  agent     per (tenant, agent), when the caller passes agent=;
  tenant    per tenant, so one tenant cannot exhaust another's budget
            (noisy-neighbour isolation); per-tenant overrides are supported;
  global    a safety bucket for the whole gateway, much higher by default.

All buckets are peeked first and consumed only if every one has budget, so a
request denied by one bucket never drains another. Every bucket key gets a TTL
so idle sessions don't leak Redis memory. Time comes from redis.call('TIME')
inside the script, so replicas with skewed clocks stay consistent. The script
is sent once and then invoked by EVALSHA (reloaded on NOSCRIPT).

Configuration (constructor arguments override environment variables):
  RATE_AGENT_CAPACITY / RATE_AGENT_REFILL        default 200 / 100 per second
  RATE_TENANT_CAPACITY / RATE_TENANT_REFILL      default 400 / 200 per second
  RATE_GLOBAL_CAPACITY / RATE_GLOBAL_REFILL      default 10000 / 5000 per second
  RATE_TENANT_OVERRIDES  JSON {"tenant": {"capacity": n, "refill": r}, ...}
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Dict, Optional, Tuple

import redis.asyncio as redis
from redis.exceptions import NoScriptError

_LUA = """
local requested = tonumber(ARGV[1])
local ttl       = tonumber(ARGV[2])
local t = redis.call('TIME')
local now = tonumber(t[1]) + (tonumber(t[2]) / 1000000)

local levels = {}
for i = 1, #KEYS do
  local cap  = tonumber(ARGV[1 + 2 * i])
  local rate = tonumber(ARGV[2 + 2 * i])
  local state = redis.call('HMGET', KEYS[i], 'tokens', 'ts')
  local cur  = tonumber(state[1]) or cap
  local last = tonumber(state[2]) or now
  cur = math.min(cap, cur + math.max(0, now - last) * rate)
  if cur < requested then return -i end
  levels[i] = cur
end
for i = 1, #KEYS do
  redis.call('HSET', KEYS[i], 'tokens', levels[i] - requested, 'ts', now)
  redis.call('EXPIRE', KEYS[i], ttl)
end
return 1
"""
_SHA = hashlib.sha1(_LUA.encode()).hexdigest()

DEFAULT_AGENT = (200, 100.0)
DEFAULT_TENANT = (400, 200.0)
DEFAULT_GLOBAL = (10_000, 5_000.0)


def _env_pair(prefix: str, default: Tuple[int, float]) -> Tuple[int, float]:
    return (int(os.environ.get(f"{prefix}_CAPACITY", default[0])),
            float(os.environ.get(f"{prefix}_REFILL", default[1])))


def _tenant_of(session_id: str) -> str:
    """Tenant of a tenant-scoped session id (Principal.scope_id is the JSON
    array [tenant, session]); an unscoped id belongs to the default tenant."""
    try:
        value = json.loads(session_id)
    except (TypeError, ValueError):
        return "default"
    if isinstance(value, list) and len(value) == 2 and isinstance(value[0], str):
        return value[0]
    return "default"


def _key_part(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


class RedisTokenBucketRateLimiter:
    def __init__(self, capacity: int, refill_rate: float, redis_client=None, key_ttl: int = 3600, *,
                 agent: Optional[Tuple[int, float]] = None, tenant: Optional[Tuple[int, float]] = None,
                 global_: Optional[Tuple[int, float]] = None,
                 tenant_overrides: Optional[Dict[str, Tuple[int, float]]] = None):
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.key_ttl = key_ttl
        self.agent_bucket = agent or _env_pair("RATE_AGENT", DEFAULT_AGENT)
        self.tenant_bucket = tenant or _env_pair("RATE_TENANT", DEFAULT_TENANT)
        self.global_bucket = global_ or _env_pair("RATE_GLOBAL", DEFAULT_GLOBAL)
        if tenant_overrides is None:
            raw = json.loads(os.environ.get("RATE_TENANT_OVERRIDES", "{}") or "{}")
            tenant_overrides = {name: (int(v["capacity"]), float(v["refill"])) for name, v in raw.items()}
        self.tenant_overrides = dict(tenant_overrides)
        for cap, rate in (self.agent_bucket, self.tenant_bucket, self.global_bucket,
                          *self.tenant_overrides.values()):
            if cap <= 0 or rate < 0:
                raise ValueError("Rate limit capacity must be positive and refill non-negative")
        if redis_client is not None:
            self.redis = redis_client
        else:
            url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
            self.redis = redis.from_url(url, decode_responses=True)
        self._sha = _SHA

    def buckets(self, session_id: str, *, tenant: Optional[str] = None, agent: Optional[str] = None):
        """[(key, capacity, refill)] checked for one request, narrowest first."""
        tenant = _tenant_of(session_id) if tenant is None else tenant
        out = [(f"rl:s:{session_id}", self.capacity, self.refill_rate)]
        if agent is not None:
            out.append((f"rl:a:{_key_part(tenant)}:{_key_part(agent)}", *self.agent_bucket))
        out.append((f"rl:t:{_key_part(tenant)}", *self.tenant_overrides.get(tenant, self.tenant_bucket)))
        out.append(("rl:g", *self.global_bucket))
        return out

    async def consume(self, session_id: str, tokens: int = 1, *, tenant: Optional[str] = None,
                      agent: Optional[str] = None) -> bool:
        return await self.check(session_id, tokens, tenant=tenant, agent=agent) == 1

    async def check(self, session_id: str, tokens: int = 1, *, tenant: Optional[str] = None,
                    agent: Optional[str] = None) -> int:
        """1 when allowed; otherwise -i for the first bucket (1-based, in
        buckets() order) without budget."""
        buckets = self.buckets(session_id, tenant=tenant, agent=agent)
        keys = [key for key, _, _ in buckets]
        args = [tokens, self.key_ttl]
        for _, cap, rate in buckets:
            args += [cap, rate]
        try:
            res = await self.redis.evalsha(self._sha, len(keys), *keys, *args)
        except NoScriptError:
            self._sha = await self.redis.script_load(_LUA)
            res = await self.redis.evalsha(self._sha, len(keys), *keys, *args)
        return int(res)

    async def close(self):
        try:
            await self.redis.aclose()
        except Exception:
            pass
