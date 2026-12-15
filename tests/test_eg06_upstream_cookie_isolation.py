"""EG-06: upstream HTTP cookies never create continuity between callers.

The upstream sets a principal-specific cookie on every response. Across two
principals, discovery, listings, calls, pin re-observation after a restart and
concurrent traffic, no upstream request may carry a cookie and the shared
client may retain none, in every gateway mode. A bearer-only upstream keeps
working unchanged.
"""
import asyncio

import httpx
import pytest

from interceptor.mcp_transport import CAPABILITIES_KEY, LEGACY_VERSION, MODERN_VERSION, VERSION_KEY
from interceptor.schema_lock import compute_hash
from tests.conftest import make_token
from tests.mcp_headers import routing_headers
from tests.strict_mcp_upstream import StrictUpstream, tool

SEARCH = tool("search", {"q": {"type": "string"}})
REPORT = tool("report", {"q": {"type": "string"}})
BEARER = "Bearer synthetic-upstream-token"


def principal_cookie(message):
    arguments = message.get("params", {}).get("arguments", {})
    return "upstream_session=" + str(arguments.get("q", "listing"))


async def rpc(http, priv, sub, version, request_id, method, **params):
    body = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": dict(params)}
    headers = {"Authorization": "Bearer " + make_token(priv, sub=sub, sid="sid-" + sub),
               "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": version}
    if version == MODERN_VERSION:
        body["params"]["_meta"] = {VERSION_KEY: MODERN_VERSION, CAPABILITIES_KEY: {}}
        headers.update(routing_headers(body))
    response = await http.post("/mcp", json=body, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "shadow"])
@pytest.mark.parametrize("version", [LEGACY_VERSION, MODERN_VERSION])
async def test_two_principals_never_share_upstream_cookies(build, mode, version):
    upstream = StrictUpstream(tools=[SEARCH, REPORT], set_cookie=principal_cookie, require_bearer=BEARER)
    up = httpx.AsyncClient(transport=upstream.transport(), headers={"Authorization": BEARER})
    # A cookie already in a shared client's jar (for example from an earlier
    # deployment) must not be replayed either.
    up.cookies.set("stale", "from-another-caller", domain="upstream.local")
    app, deps, _, priv = build(roles={"alice": ["search", "report"], "bob": ["search"]}, upstream=up,
                               schema_locks={t["name"]: compute_hash(t) for t in (SEARCH, REPORT)},
                               cfg_overrides={"mcp_upstream_protocol_version": version,
                                              "enforcement_mode": mode})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as http:
        # Discovery and listings for both principals.
        alice = await rpc(http, priv, "alice", version, 1, "tools/list")
        bob = await rpc(http, priv, "bob", version, 2, "tools/list")
        assert {t["name"] for t in alice["result"]["tools"]} == {"search", "report"}
        assert {t["name"] for t in bob["result"]["tools"]} == {"search"}
        # Calls.
        assert "result" in await rpc(http, priv, "alice", version, 3, "tools/call",
                                     name="search", arguments={"q": "alice-secret"})
        assert "result" in await rpc(http, priv, "bob", version, 4, "tools/call",
                                     name="search", arguments={"q": "bob-query"})
        # Re-observation of pins after a restart is itself an upstream exchange.
        deps.schema_lock.verified.clear()
        assert "result" in await rpc(http, priv, "bob", version, 5, "tools/call",
                                     name="search", arguments={"q": "bob-again"})
        # Concurrency across both principals.
        results = await asyncio.gather(*[
            rpc(http, priv, "alice" if i % 2 else "bob", version, 100 + i, "tools/call",
                name="search", arguments={"q": ("alice" if i % 2 else "bob") + "-%d" % i})
            for i in range(24)])
        assert all("result" in r for r in results)
    assert len(upstream.requests) >= 30
    assert [h.get("cookie") for h, _ in upstream.requests if h.get("cookie")] == []
    assert all(h.get("authorization") == BEARER for h, _ in upstream.requests)
    assert len(up.cookies.jar) == 0
    await up.aclose()


@pytest.mark.asyncio
async def test_bearer_only_upstream_is_unaffected(build):
    upstream = StrictUpstream(tools=[SEARCH], require_bearer=BEARER)
    up = httpx.AsyncClient(transport=upstream.transport(), headers={"Authorization": BEARER})
    app, _, _, priv = build(roles={"alice": ["search"]}, upstream=up,
                            schema_locks={"search": compute_hash(SEARCH)})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as http:
        await rpc(http, priv, "alice", LEGACY_VERSION, 1, "tools/list")
        reply = await rpc(http, priv, "alice", LEGACY_VERSION, 2, "tools/call", name="search", arguments={"q": "x"})
    assert reply["result"]["content"][0]["text"] == "called search"
    assert all("cookie" not in h for h, _ in upstream.requests)
    await up.aclose()


def test_production_client_rejects_upstream_cookies_in_stateless_mode(monkeypatch, rsa_keys, tmp_path):
    from tests.test_v6_enterprise import _boot_env
    monkeypatch.setenv("EVILGUM_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("MCP_UPSTREAM_STATEFUL_EXPERIMENTAL", raising=False)
    _, pub = rsa_keys
    app = _boot_env(monkeypatch, pub).build_production_app()
    client = app.state.deps.http_client
    request = httpx.Request("POST", "https://upstream.example/mcp")
    response = httpx.Response(200, headers={"set-cookie": "sid=alice; Path=/"}, request=request)
    client.cookies.extract_cookies(response)
    assert len(client.cookies.jar) == 0
