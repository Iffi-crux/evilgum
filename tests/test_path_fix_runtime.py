"""Single-worker request path: blocking work runs off the event loop, lookups
are cached with invalidation, post-dispatch failures report possible
execution, and the latency histogram is cumulative exactly once."""
import asyncio
import threading
import time

import fakeredis.aioredis as fakeredis
import httpx
import pytest
from fastapi.testclient import TestClient

from interceptor.auth import JwtVerifier
from interceptor.identity_registry import IdentityDisabled, IdentityRegistry
from interceptor.metrics import MetricsCollector
from interceptor.rbac import RbacEngine
from interceptor.taint import TaintEngine
from mesh.semantic_waf import PiiSpan
from tests.conftest import FakeUpstream, make_token


class SlowPii:
    """Stands in for Presidio/spaCy: CPU-bound and synchronous."""
    def __init__(self, seconds):
        self.seconds = seconds
        self.threads = []

    def find(self, text):
        self.threads.append(threading.get_ident())
        time.sleep(self.seconds)
        return []


@pytest.mark.asyncio
async def test_event_loop_keeps_serving_during_egress_scan(build):
    pii = SlowPii(0.6)
    up = FakeUpstream({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "data"}]}})
    app, _, _, priv = build(roles={"agent-1": ["read_file"]}, upstream=up, pii=pii)
    gaps, stop = [], asyncio.Event()

    async def ticker():
        last = time.perf_counter()
        while not stop.is_set():
            await asyncio.sleep(0.01)
            now = time.perf_counter()
            gaps.append(now - last)
            last = now

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://gw.test") as client:
        tick = asyncio.create_task(ticker())
        call = asyncio.create_task(client.post("/rpc", headers={"Authorization": "Bearer " + make_token(priv)},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "read_file", "arguments": {}}}))
        await asyncio.sleep(0.15)
        started = time.perf_counter()
        health = await client.get("/healthz")              # served while NER runs
        health_latency = time.perf_counter() - started
        response = await call
        stop.set()
        await tick
    assert response.json()["result"]["content"][0]["text"] == "data"
    assert health.status_code == 200 and health_latency < 0.3
    assert max(gaps) < 0.3, max(gaps)
    assert pii.threads and threading.get_ident() not in pii.threads


@pytest.mark.asyncio
async def test_identity_lookup_is_cached_off_loop_and_invalidated_by_offboarding(tmp_path):
    registry = IdentityRegistry(tmp_path / "s.db", cache_ttl=60)
    opened = []
    real_db = registry._db
    registry._db = lambda: opened.append(threading.get_ident()) or real_db()
    now = int(time.time()) + 10
    for _ in range(20):
        await registry.authorize_async("acme", "agent", now)
    assert len(opened) == 1 and threading.get_ident() not in opened
    registry.offboard("acme", "agent")                       # in-process write invalidates
    with pytest.raises(IdentityDisabled):
        await registry.authorize_async("acme", "agent", now)
    registry.reinstate("acme", "agent")
    await registry.authorize_async("acme", "agent", int(time.time()) + 100)


def test_identity_cache_disabled_reads_every_time(tmp_path):
    registry = IdentityRegistry(tmp_path / "s.db", cache_ttl=0)
    other_process = IdentityRegistry(tmp_path / "s.db", cache_ttl=0)
    registry.authorize("t", "a", int(time.time()) + 5)
    other_process.offboard("t", "a")
    with pytest.raises(IdentityDisabled):
        registry.authorize("t", "a", int(time.time()) + 5)
    assert registry._cache == {}


@pytest.mark.asyncio
async def test_rbac_cache_ttl_invalidation_and_bounds():
    store, loads = {("t", "a"): ["read_file"]}, []

    async def loader(tenant, agent):
        loads.append((tenant, agent))
        return store.get((tenant, agent))

    uncached = RbacEngine(loader, cache_ttl=0.0)
    for i in range(500):
        await uncached.allowed_tools(f"agent-{i}", tenant_id="t")
    assert uncached._cache == {}                              # TTL 0 stores nothing

    engine = RbacEngine(loader, cache_ttl=60, cache_max_entries=10)
    loads.clear()
    for _ in range(5):
        assert await engine.is_authorized("a", "read_file", tenant_id="t")
    assert loads == [("t", "a")]
    store[("t", "a")] = []
    engine.invalidate("a", tenant_id="t")
    assert not await engine.is_authorized("a", "read_file", tenant_id="t")
    for i in range(100):
        await engine.allowed_tools(f"agent-{i}", tenant_id="t")
    assert len(engine._cache) <= 10
    # A load that raced an invalidation is not cached.
    async def racing(tenant, agent):
        engine.invalidate()
        return ["stale"]
    engine._loader = racing
    await engine.allowed_tools("z", tenant_id="t")
    assert ("t", "z") not in engine._cache


@pytest.mark.asyncio
async def test_jwks_verification_runs_off_loop(cfg, rsa_keys):
    priv, pub = rsa_keys
    verifier = JwtVerifier(cfg)
    threads = []

    class SlowJwks:
        def get_signing_key_from_jwt(self, token):
            threads.append(threading.get_ident())
            time.sleep(0.2)                                   # a synchronous key-set fetch
            return type("Key", (), {"key": pub})()
    verifier._jwk_client = SlowJwks()
    principal = await verifier.verify_async(make_token(priv))
    assert principal.agent_id == "agent-1"
    assert threads and threading.get_ident() not in threads


class CaptureFails(TaintEngine):
    async def capture_source_output(self, *args, **kwargs):
        raise RuntimeError("taint store write failed")


def test_post_dispatch_failure_is_502_execution_may_have_occurred(build, cfg):
    taint = CaptureFails(cfg, redis_client=fakeredis.FakeRedis(decode_responses=True))
    up = FakeUpstream({"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
    app, _, up, priv = build(roles={"agent-1": ["read_file"]}, upstream=up, taint=taint,
                             cfg_overrides={"taint_mode": "value"})
    with TestClient(app) as client:
        r = client.post("/rpc", headers={"Authorization": "Bearer " + make_token(priv)}, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
    assert up.called and r.status_code == 502
    assert "Execution may have occurred; do not automatically retry" in r.json()["error"]["message"]


def test_rbac_outage_during_tools_list_is_503(build):
    class Flaky(RbacEngine):
        def __init__(self):
            super().__init__(self.load, cache_ttl=0)
            self.fail = False
        async def load(self, tenant, agent):
            if self.fail:
                raise ConnectionError("role store down")
            return ["*"]
    rbac = Flaky()
    up = FakeUpstream({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}})
    app, _, _, priv = build(upstream=up, rbac=rbac)
    with TestClient(app) as client:
        headers = {"Authorization": "Bearer " + make_token(priv)}
        assert "result" in client.post("/rpc", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()
        rbac.fail = True
        r = client.post("/rpc", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 503 and r.json()["error"]["code"] == -32003


def test_latency_histogram_counts_each_observation_once():
    m = MetricsCollector()
    for seconds in (0.0005, 0.003, 0.003, 0.2, 10.0):
        m.observe_latency(seconds)
    buckets = {line.split('le="')[1].split('"')[0]: int(line.rsplit(" ", 1)[1])
               for line in m.render().splitlines() if "_bucket{" in line}
    assert buckets["0.001"] == 1 and buckets["0.0025"] == 1 and buckets["0.005"] == 3
    assert buckets["0.25"] == 4 and buckets["5.0"] == 4 and buckets["+Inf"] == 5
    values = [buckets[k] for k in buckets]
    assert values == sorted(values)
