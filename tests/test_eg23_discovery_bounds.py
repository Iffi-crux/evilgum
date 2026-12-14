"""EG-23: one validation for single-page and paginated discovery listings.

For every listing type, a duplicate identifier and more than MAX_LIST_ITEMS
items fail closed whether the upstream returns one page or several; exactly
the limit is accepted. The byte limit still applies to a single page.
"""
import json

import httpx
import pytest

from interceptor.mcp_transport import LIST_METHODS, MAX_LIST_ITEMS
from tests.conftest import make_token

HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}


def item(method, i):
    if method == "tools/list":
        return {"name": "t%d" % i, "description": "Synthetic", "inputSchema": {"type": "object"}}
    if method == "resources/list":
        return {"uri": "repo://r/%d" % i, "name": "r%d" % i}
    if method == "resources/templates/list":
        return {"uriTemplate": "repo://t%d/{x}" % i, "name": "t%d" % i}
    return {"name": "p%d" % i, "arguments": []}


def upstream_serving(method, items, pages, sent):
    key = LIST_METHODS[method][0]
    size = -(-len(items) // pages)
    chunks = [items[i * size:(i + 1) * size] for i in range(pages)]

    async def handler(request):
        message = json.loads(request.content)
        sent.append(message)
        cursor = message.get("params", {}).get("cursor")
        index = 0 if cursor is None else int(cursor[1:])
        result = {key: chunks[index]}
        if index + 1 < pages:
            result["nextCursor"] = "c%d" % (index + 1)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})
    return httpx.MockTransport(handler)


async def list_once(build, method, items, pages, cfg_overrides=None):
    sent = []
    async with httpx.AsyncClient(transport=upstream_serving(method, items, pages, sent)) as up:
        app, _, _, priv = build(roles={"agent-1": ["t0"]}, upstream=up, schema_locks={},
                                cfg_overrides=cfg_overrides)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            response = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": {}},
                                         headers={**HEADERS, "Authorization": "Bearer " + make_token(priv)})
    return response, sent


def failed_closed(response):
    return response.status_code == 502 and response.json()["error"]["code"] and "result" not in response.json()


@pytest.mark.asyncio
@pytest.mark.parametrize("pages", [1, 2], ids=["one-page", "two-pages"])
@pytest.mark.parametrize("method", sorted(LIST_METHODS))
async def test_limit_is_accepted(build, method, pages):
    items = [item(method, i) for i in range(MAX_LIST_ITEMS)]
    response, sent = await list_once(build, method, items, pages)
    assert response.status_code == 200, response.text
    assert "result" in response.json() and len(sent) == pages


@pytest.mark.asyncio
@pytest.mark.parametrize("pages", [1, 2], ids=["one-page", "two-pages"])
@pytest.mark.parametrize("method", sorted(LIST_METHODS))
async def test_limit_plus_one_fails_closed(build, method, pages):
    items = [item(method, i) for i in range(MAX_LIST_ITEMS + 1)]
    response, _ = await list_once(build, method, items, pages)
    assert failed_closed(response), response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("pages", [1, 2], ids=["one-page", "two-pages"])
@pytest.mark.parametrize("method", sorted(LIST_METHODS))
async def test_duplicate_identifier_fails_closed(build, method, pages):
    items = [item(method, 0), item(method, 1), item(method, 2), item(method, 0)]
    response, _ = await list_once(build, method, items, pages)
    assert failed_closed(response), response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("method", sorted(LIST_METHODS))
async def test_item_without_identity_fails_closed_on_one_page(build, method):
    broken = dict(item(method, 1))
    broken.pop(LIST_METHODS[method][1])
    response, _ = await list_once(build, method, [item(method, 0), broken], 1)
    assert failed_closed(response), response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("method", sorted(LIST_METHODS))
async def test_byte_limit_still_applies_to_one_page(build, method):
    items = [item(method, i) for i in range(MAX_LIST_ITEMS)]
    response, _ = await list_once(build, method, items, 1, cfg_overrides={"mcp_max_response_bytes": 2048})
    assert failed_closed(response), response.text
