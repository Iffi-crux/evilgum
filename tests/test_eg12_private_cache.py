"""EG-12: personalized MCP results are never reusable across principals.

Every modern cacheable result EvilGum returns (tools/list, resources/list,
resources/templates/list, prompts/list, resources/read) is filtered or
inspected per principal, so after all transformations it carries
``cacheScope: private`` and ``ttlMs: 0`` whatever the upstream hinted. Legacy
clients never receive modern-only fields. HTTP responses are ``no-store``.
"""
import httpx
import pytest

from interceptor.mcp_transport import CAPABILITIES_KEY, LEGACY_VERSION, MODERN_VERSION, VERSION_KEY
from interceptor.resource_policy import compute_prompt_hash, compute_resource_hash, compute_template_hash
from interceptor.schema_lock import compute_hash
from tests.conftest import make_token
from tests.mcp_headers import routing_headers
from tests.strict_mcp_upstream import StrictUpstream, tool

A, B, C = tool("alpha"), tool("beta"), tool("gamma")
README = {"uri": "repo://docs/readme", "name": "readme"}
FILES = {"uriTemplate": "repo://files/{name}", "name": "files"}
SUMMARY = {"name": "summarize", "arguments": []}
CACHEABLE = [("tools/list", {}), ("resources/list", {}), ("resources/templates/list", {}),
             ("prompts/list", {}), ("resources/read", {"uri": README["uri"]})]
PAIRS = [(LEGACY_VERSION, LEGACY_VERSION), (MODERN_VERSION, LEGACY_VERSION),
         (LEGACY_VERSION, MODERN_VERSION), (MODERN_VERSION, MODERN_VERSION)]


class Gateway:
    def __init__(self, http, priv, version):
        self.http, self.priv, self.version, self.next_id = http, priv, version, 0

    async def rpc(self, method, sub="alice", **params):
        self.next_id += 1
        body = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": dict(params)}
        headers = {"Authorization": "Bearer " + make_token(self.priv, sub=sub, sid="sid-" + sub),
                   "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": self.version}
        if self.version == MODERN_VERSION:
            body["params"]["_meta"] = {VERSION_KEY: MODERN_VERSION, CAPABILITIES_KEY: {}}
            headers.update(routing_headers(body))
        return await self.http.post("/mcp", json=body, headers=headers)


@pytest.fixture
def gateway(build):
    def _gateway(client_version, upstream_version, roles, *, cache_scope="public", ttl_ms=600000):
        upstream = StrictUpstream(tools=[A, B, C], resources=[README], templates=[FILES], prompts=[SUMMARY],
                                  cache_scope=cache_scope, ttl_ms=ttl_ms)
        up = httpx.AsyncClient(transport=upstream.transport())
        app, deps, _, priv = build(roles=roles, upstream=up,
                                   schema_locks={t["name"]: compute_hash(t) for t in (A, B, C)},
                                   cfg_overrides={"mcp_upstream_protocol_version": upstream_version})
        lock = deps.schema_lock
        lock.prompt_locks[SUMMARY["name"]] = compute_prompt_hash(SUMMARY)
        lock.resource_locks[README["uri"]] = compute_resource_hash(README)
        lock.template_locks[FILES["uriTemplate"]] = compute_template_hash(FILES)
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway")
        return Gateway(http, priv, client_version), upstream
    return _gateway


@pytest.mark.asyncio
@pytest.mark.parametrize("scope,ttl", [("public", 600000), ("private", 600000), ("public", 0)])
@pytest.mark.parametrize("client_version,upstream_version", PAIRS)
async def test_cacheable_results_are_private_and_immediately_stale(gateway, client_version, upstream_version,
                                                                   scope, ttl):
    client, _ = gateway(client_version, upstream_version, {"alice": ["alpha", "resource:*", "resource-template:*", "prompt:*"]}, cache_scope=scope, ttl_ms=ttl)
    for method, params in CACHEABLE:
        response = await client.rpc(method, **params)
        assert response.status_code == 200, (method, response.text)
        assert response.headers.get("cache-control") == "no-store", method
        result = response.json()["result"]
        if client_version == MODERN_VERSION:
            assert (result.get("cacheScope"), result.get("ttlMs")) == ("private", 0), method
            assert result["resultType"] == "complete"
        else:
            assert not {"resultType", "cacheScope", "ttlMs"} & set(result), method


@pytest.mark.asyncio
@pytest.mark.parametrize("upstream_version", [LEGACY_VERSION, MODERN_VERSION])
async def test_role_change_is_visible_immediately_and_stays_private(gateway, upstream_version):
    roles = {"alice": ["alpha", "beta"]}
    client, _ = gateway(MODERN_VERSION, upstream_version, roles)
    first = (await client.rpc("tools/list")).json()["result"]
    assert [t["name"] for t in first["tools"]] == ["alpha", "beta"]
    roles["alice"] = ["alpha"]
    second = (await client.rpc("tools/list")).json()["result"]
    assert [t["name"] for t in second["tools"]] == ["alpha"]
    assert (second["cacheScope"], second["ttlMs"]) == ("private", 0)


class SpecCachingClient:
    """A client cache that honours cacheScope/ttlMs as the MCP SDK contract
    describes: public results are shared by every account on the client,
    private ones only within the same authorization context."""

    def __init__(self, gateway, clock):
        self.gateway, self.clock, self.entries, self.network = gateway, clock, {}, 0

    async def list_tools(self, account):
        for key in (("public",), ("private", account)):
            hit = self.entries.get(key)
            if hit is not None and hit[0] > self.clock[0]:
                return hit[1]
        self.network += 1
        result = (await self.gateway.rpc("tools/list", sub=account)).json()["result"]
        key = ("public",) if result["cacheScope"] == "public" else ("private", account)
        self.entries[key] = (self.clock[0] + result["ttlMs"], result["tools"])
        return result["tools"]


@pytest.mark.asyncio
@pytest.mark.parametrize("upstream_version", [LEGACY_VERSION, MODERN_VERSION])
async def test_caching_client_switching_accounts_never_reuses_another_principals_listing(gateway, upstream_version):
    client, _ = gateway(MODERN_VERSION, upstream_version, {"alice": ["alpha", "beta"], "bob": ["gamma"]})
    cache = SpecCachingClient(client, clock=[0])
    assert [t["name"] for t in await cache.list_tools("alice")] == ["alpha", "beta"]
    assert [t["name"] for t in await cache.list_tools("bob")] == ["gamma"]
    assert [t["name"] for t in await cache.list_tools("alice")] == ["alpha", "beta"]
    assert cache.network == 3


@pytest.mark.asyncio
async def test_discovery_and_errors_are_not_stored(gateway):
    client, _ = gateway(MODERN_VERSION, MODERN_VERSION, {"alice": ["alpha"]})
    discovery = await client.rpc("server/discover")
    assert discovery.headers.get("cache-control") == "no-store"
    assert discovery.json()["result"]["cacheScope"] == "private"
    denied = await client.rpc("tools/call", name="beta", arguments={})
    assert "error" in denied.json() and denied.headers.get("cache-control") == "no-store"
