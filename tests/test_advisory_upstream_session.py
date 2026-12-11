"""Session-free gateway with a server that issues, but does not need, a session.

GitHub's MCP server issues MCP-Session-Id at initialize and serves every later
request without it. The gateway must close that session, never send it, never
expose it, and still refuse a session issued by any other response.
"""
import json

import httpx
import pytest

from tests.conftest import make_token

HEADERS = {'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-11-25'}
INIT = {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
    'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}}}
PING = {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}


def _upstream(calls, *, delete_status=204, ping_session=False):
    async def handler(request):
        calls.append((request.method, request.headers.get('mcp-session-id')))
        if request.method == 'DELETE':
            return httpx.Response(delete_status)
        message = json.loads(request.content)
        if message['method'] == 'initialize':
            return httpx.Response(200, headers={'MCP-Session-Id': 'advisory-sid'},
                json={'jsonrpc': '2.0', 'id': 1, 'result': {'protocolVersion': '2025-11-25', 'capabilities': {}}})
        return httpx.Response(200, headers={'MCP-Session-Id': 'late-sid'} if ping_session else {},
                              json={'jsonrpc': '2.0', 'id': 2, 'result': {}})
    return httpx.MockTransport(handler)


@pytest.mark.asyncio
@pytest.mark.parametrize('delete_status', [204, 405, 500])
async def test_issued_session_is_closed_never_sent_and_never_exposed(build, delete_status):
    calls = []
    async with httpx.AsyncClient(transport=_upstream(calls, delete_status=delete_status)) as upstream:
        app, _, _, priv = build(upstream=upstream)
        auth = {**HEADERS, 'Authorization': 'Bearer ' + make_token(priv)}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gateway') as client:
            init = await client.post('/mcp', json=INIT, headers=auth)
            assert init.status_code == 200 and 'mcp-session-id' not in init.headers
            assert 'advisory-sid' not in init.text
            assert (await client.post('/mcp', json=PING, headers=auth)).status_code == 200
    # initialize (no session sent), DELETE of the issued session, then ping without it.
    assert calls == [('POST', None), ('DELETE', 'advisory-sid'), ('POST', None)]


@pytest.mark.asyncio
async def test_session_issued_by_a_later_response_is_still_refused(build):
    calls = []
    async with httpx.AsyncClient(transport=_upstream(calls, ping_session=True)) as upstream:
        app, _, _, priv = build(upstream=upstream)
        auth = {**HEADERS, 'Authorization': 'Bearer ' + make_token(priv)}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gateway') as client:
            assert (await client.post('/mcp', json=INIT, headers=auth)).status_code == 200
            refused = await client.post('/mcp', json=PING, headers=auth)
    assert refused.status_code == 502 and 'late-sid' not in refused.text
