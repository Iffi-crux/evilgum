"""Experimental stateful upstream path must preserve identity boundaries."""
import json

import httpx
import pytest

from interceptor.upstream_session_store import UpstreamSessionStore
from interceptor.upstream_sessions import UpstreamSessions
from tests.conftest import make_token

HEADERS = {'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-11-25'}
INIT = {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
    'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}}}
PING = {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}


@pytest.mark.asyncio
async def test_other_tenant_cannot_reuse_session_or_upstream_cookie(build, tmp_path):
    calls = []
    async def handler(request):
        calls.append(request)
        if request.method == 'DELETE':
            assert request.headers['mcp-session-id'] == 'private-sid'
            return httpx.Response(204)
        message = json.loads(request.content)
        if message['method'] == 'initialize':
            assert not request.headers.get('mcp-session-id') and not request.headers.get('cookie')
            return httpx.Response(200, headers={'MCP-Session-Id':'private-sid', 'Set-Cookie':'secret=cookie'},
                json={'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-11-25','capabilities':{}}})
        assert request.headers['mcp-session-id'] == 'private-sid' and not request.headers.get('cookie')
        return httpx.Response(200, json={'jsonrpc':'2.0','id':2,'result':{}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream:
        app, deps, _, priv = build(upstream=upstream)
        deps.upstream_sessions = UpstreamSessions(store=UpstreamSessionStore(tmp_path/'sessions.db', b'k'*32, 'upstream'))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gateway') as client:
            a = {**HEADERS, 'Authorization':'Bearer '+make_token(priv, tenant='customer-a')}
            b = {**HEADERS, 'Authorization':'Bearer '+make_token(priv, tenant='customer-b')}
            init = await client.post('/mcp', json=INIT, headers=a)
            assert init.status_code == 200 and 'mcp-session-id' not in init.headers
            assert (await client.post('/mcp', json=PING, headers=a)).status_code == 200
            before = len(calls)
            denied = await client.post('/mcp', json=PING, headers=b)
            assert denied.status_code == 502 and len(calls) == before
            assert 'private-sid' not in denied.text
        async def close(sid):
            response = await upstream.delete('https://upstream.local/rpc', headers={'MCP-Session-Id': sid, 'Cookie': ''})
            assert response.status_code == 204
        assert await deps.upstream_sessions.reap(close, all_sessions=True) == 0


@pytest.mark.asyncio
async def test_uncertain_initialize_is_not_replayed_after_restart(build, tmp_path):
    calls = []
    async def handler(request):
        calls.append(request)
        raise httpx.ReadTimeout('synthetic timeout', request=request)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream:
        app, deps, _, priv = build(upstream=upstream)
        store = UpstreamSessionStore(tmp_path/'sessions.db', b'k'*32, 'upstream')
        deps.upstream_sessions = UpstreamSessions(store=store)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gateway') as client:
            headers = {**HEADERS, 'Authorization':'Bearer '+make_token(priv, tenant='customer-a')}
            assert (await client.post('/mcp', json=INIT, headers=headers)).status_code == 502
            deps.upstream_sessions = UpstreamSessions(store=UpstreamSessionStore(tmp_path/'sessions.db', b'k'*32, 'upstream'))
            assert (await client.post('/mcp', json=INIT, headers=headers)).status_code == 502
        assert len(calls) == 1
