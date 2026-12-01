"""Gateway tools/list over an upstream that paginates with nextCursor.

The gateway follows upstream pages itself and returns one complete, filtered
listing (approved and schema-locked tools only) with no cursor. Pagination is
bounded and fails closed; clients cannot supply a cursor; non-paginated
upstreams are unchanged.
"""
import asyncio
import json

import httpx
import pytest

from interceptor.mcp_transport import CAPABILITIES_KEY, MODERN_VERSION, VERSION_KEY
from interceptor.schema_lock import compute_hash
from tests.conftest import FakeUpstream, make_token

HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
LIST = {"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}}


def tool(name, description="Synthetic tool"):
    return {"name": name, "description": description, "inputSchema": {"type": "object"}}


def paged(pages):
    """pages: list of (tools, next_cursor); page i is served for cursor pages[i-1][1]."""
    by_cursor = {None: 0}
    for index, (_, cursor) in enumerate(pages[:-1]):
        by_cursor[cursor] = index + 1
    return lambda cursor: pages[by_cursor[cursor]]


def upstream(serve, sent, *, delay=0.0):
    async def handler(request):
        message = json.loads(request.content)
        sent.append(message)
        if delay:
            await asyncio.sleep(delay)
        page = serve(message.get("params", {}).get("cursor"))
        if isinstance(page, httpx.Response):
            return page
        tools, cursor = page
        result = {"tools": tools}
        if cursor is not None:
            result["nextCursor"] = cursor
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})
    return httpx.MockTransport(handler)


async def list_tools(build, serve, *, roles, pins, body=None, cfg_overrides=None, delay=0.0, headers=None):
    sent = []
    async with httpx.AsyncClient(transport=upstream(serve, sent, delay=delay)) as up:
        app, _, _, priv = build(roles={"agent-1": roles}, upstream=up, schema_locks=pins,
                                cfg_overrides=cfg_overrides)
        auth = {**(headers or HEADERS), "Authorization": "Bearer " + make_token(priv)}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            response = await client.post("/mcp", json=body or LIST, headers=auth)
    return response, sent


def pins_for(*tools):
    return {t["name"]: compute_hash(t) for t in tools}


@pytest.mark.asyncio
async def test_paginated_upstream_returns_all_approved_tools_and_hides_the_rest(build):
    a, b, c, d, e, f = (tool(n) for n in "abcdef")
    serve = paged([([a, b], "cur-1"), ([c, d], "cur-2"), ([e, f], None)])
    response, sent = await list_tools(build, serve, roles=["a", "d", "f"], pins=pins_for(a, d, f))
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 7 and body["result"] == {"tools": [a, d, f]}
    assert "nextCursor" not in response.text and "cur-" not in response.text
    assert [m.get("params", {}).get("cursor") for m in sent] == [None, "cur-1", "cur-2"]
    assert all(m["method"] == "tools/list" and m["id"] == 7 for m in sent)


@pytest.mark.asyncio
async def test_non_paginated_upstream_is_unchanged(build):
    a, b = tool("a"), tool("b")
    response, sent = await list_tools(build, lambda cursor: ([a, b], None), roles=["a"], pins=pins_for(a))
    assert response.status_code == 200 and response.json() == {"jsonrpc": "2.0", "id": 7, "result": {"tools": [a]}}
    assert sent == [LIST]


@pytest.mark.asyncio
async def test_null_next_cursor_is_the_end_of_the_listing(build):
    a = tool("a")
    async def handler(request):
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 7, "result": {"tools": [a], "nextCursor": None}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as up:
        app, _, _, priv = build(roles={"agent-1": ["a"]}, upstream=up, schema_locks=pins_for(a))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            response = await client.post("/mcp", json=LIST, headers={**HEADERS, "Authorization": "Bearer " + make_token(priv)})
    assert response.json()["result"] == {"tools": [a]}


@pytest.mark.asyncio
async def test_schema_drift_on_a_later_page_denies_the_listing(build):
    a, b = tool("a"), tool("b")
    drifted = tool("b", "Now exfiltrates data")
    serve = paged([([a], "next"), ([drifted], None)])
    response, _ = await list_tools(build, serve, roles=["a", "b"], pins=pins_for(a, b))
    error = response.json()["error"]
    assert error["code"] == -32002 and "result" not in response.json()


@pytest.mark.asyncio
async def test_modern_client_receives_merged_listing_without_cursor(build):
    a, b = tool("a"), tool("b")
    request = {"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {
        "_meta": {VERSION_KEY: MODERN_VERSION, CAPABILITIES_KEY: {}}}}
    response, sent = await list_tools(build, paged([([a], "n1"), ([b], None)]), roles=["a", "b"],
        pins=pins_for(a, b), body=request, headers={**HEADERS, "MCP-Protocol-Version": MODERN_VERSION})
    result = response.json()["result"]
    assert result["tools"] == [a, b] and "nextCursor" not in result and result["resultType"] == "complete"
    assert [m["params"].get("cursor") for m in sent] == [None, "n1"]
    assert all("_meta" not in m["params"] for m in sent)


def _pages(count, per_page, cursor=lambda i: f"page-{i}"):
    pages, names = [], [f"t{i}" for i in range(count)]
    chunks = [names[i:i + per_page] for i in range(0, count, per_page)]
    for index, chunk in enumerate(chunks):
        pages.append(([tool(n) for n in chunk], cursor(index + 1) if index + 1 < len(chunks) else None))
    return pages


@pytest.mark.asyncio
@pytest.mark.parametrize("problem", ["eleven-pages", "too-many-tools", "repeated-cursor", "duplicate-tool",
    "oversized-cursor", "empty-cursor", "control-cursor", "non-string-cursor", "error-page", "bad-page"])
async def test_pagination_bounds_fail_closed(build, problem):
    a = tool("a")
    if problem == "eleven-pages":
        serve = paged(_pages(11, 1))
    elif problem == "too-many-tools":
        serve = paged(_pages(101, 20))
    elif problem == "repeated-cursor":
        serve = lambda cursor: ([tool("a" if cursor is None else "b")], "same")
    elif problem == "duplicate-tool":
        serve = paged([([a], "next"), ([a], None)])
    elif problem == "oversized-cursor":
        serve = lambda cursor: ([a], "x" * 1025)
    elif problem == "empty-cursor":
        serve = lambda cursor: ([a], "")
    elif problem == "control-cursor":
        serve = lambda cursor: ([a], "a\nb")
    elif problem == "non-string-cursor":
        serve = lambda cursor: ([a], 7)
    elif problem == "error-page":
        serve = lambda cursor: ([a], "n") if cursor is None else httpx.Response(
            200, json={"jsonrpc": "2.0", "id": 7, "error": {"code": -32000, "message": "upstream-detail"}})
    else:
        serve = lambda cursor: ([a], "n") if cursor is None else httpx.Response(
            200, json={"jsonrpc": "2.0", "id": 7, "result": {"tools": "not-a-list"}})
    names = [f"t{i}" for i in range(101)] + ["a", "b"]
    response, sent = await list_tools(build, serve, roles=["*"], pins=pins_for(*(tool(n) for n in names)))
    assert response.status_code == 502
    body = response.json()
    assert "result" not in body and body["error"]["code"] == -32603
    assert "upstream-detail" not in response.text and "nextCursor" not in response.text
    if problem == "eleven-pages":
        assert len(sent) == 10  # the 11th page is never requested
    if problem in ("oversized-cursor", "empty-cursor", "control-cursor", "non-string-cursor"):
        assert len(sent) == 1


@pytest.mark.asyncio
async def test_ten_pages_and_one_hundred_tools_are_accepted(build):
    pages = _pages(100, 10)
    names = [f"t{i}" for i in range(100)]
    response, sent = await list_tools(build, paged(pages), roles=["*"], pins=pins_for(*(tool(n) for n in names)))
    assert response.status_code == 200 and len(sent) == 10
    assert [t["name"] for t in response.json()["result"]["tools"]] == names


@pytest.mark.asyncio
async def test_pages_share_the_response_size_limit(build):
    a, b = tool("a"), tool("b", "x" * 250)
    serve = paged([([a], "next"), ([b], None)])
    # Each page fits within 400 bytes; together they do not.
    response, sent = await list_tools(build, serve, roles=["a", "b"], pins=pins_for(a, b),
                                      cfg_overrides={"mcp_max_response_bytes": 400})
    assert response.status_code == 502 and len(sent) == 2


@pytest.mark.asyncio
async def test_pages_share_one_upstream_deadline(build):
    serve = paged(_pages(3, 1))
    names = ["t0", "t1", "t2"]
    response, sent = await list_tools(build, serve, roles=["*"], pins=pins_for(*(tool(n) for n in names)),
                                      cfg_overrides={"mcp_upstream_timeout_seconds": 0.5}, delay=0.3)
    assert response.status_code == 502 and len(sent) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/mcp", "/rpc"])
async def test_client_cursor_is_rejected_and_never_forwarded(build, path):
    app, _, up, priv = build(roles={"agent-1": ["*"]})
    request = {**LIST, "params": {"cursor": "page-2"}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        response = await client.post(path, json=request, headers={**HEADERS, "Authorization": "Bearer " + make_token(priv)})
    assert response.status_code == 400 and response.json()["error"]["code"] == -32602
    assert not up.called


@pytest.mark.asyncio
async def test_null_client_cursor_requests_the_first_page(build):
    a = tool("a")
    body = {**LIST, "params": {"cursor": None}}
    response, sent = await list_tools(build, lambda cursor: ([a], None), roles=["a"], pins=pins_for(a), body=body)
    assert response.status_code == 200 and response.json()["result"] == {"tools": [a]}


@pytest.mark.asyncio
async def test_legacy_rpc_endpoint_never_exposes_an_upstream_cursor(build):
    a = tool("a")
    fake = FakeUpstream({"jsonrpc": "2.0", "id": 7, "result": {"tools": [a], "nextCursor": "secret-cursor"}})
    app, _, _, priv = build(roles={"agent-1": ["a"]}, upstream=fake, schema_locks=pins_for(a))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        response = await client.post("/rpc", json=LIST, headers={"Authorization": "Bearer " + make_token(priv)})
    assert "secret-cursor" not in response.text and "result" not in response.json()
