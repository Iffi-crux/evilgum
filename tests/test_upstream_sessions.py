import asyncio

import pytest

from interceptor.upstream_sessions import SessionUnavailable, UpstreamSessionExpired, UpstreamSessions
from interceptor.upstream_session_store import UpstreamSessionStore


@pytest.mark.asyncio
async def test_sessions_are_isolated_by_tenant_agent_and_credential():
    manager = UpstreamSessions()
    closed = []
    async def close(sid): closed.append(sid)
    async def create(sid, creating):
        assert sid is None and creating
        return 'initialized', 'server-secret-a'
    a = ('customer-a', 'agent-a', 'key-a')
    assert await manager.request(a, initialize=True, send=create, close=close) == 'initialized'
    async def use(sid, creating):
        assert sid == 'server-secret-a' and not creating
        return 'allowed', None
    assert await manager.request(a, initialize=False, send=use, close=close) == 'allowed'
    for other in [('customer-b', 'agent-a', 'key-a'), ('customer-a', 'agent-b', 'key-a'), ('customer-a', 'agent-a', 'key-b')]:
        with pytest.raises(SessionUnavailable):
            await manager.request(other, initialize=False, send=use, close=close)
    assert closed == []


@pytest.mark.asyncio
async def test_session_lifecycle_capacity_and_cleanup_failure():
    now = [0.0]
    manager = UpstreamSessions(max_sessions=1, ttl_seconds=2, clock=lambda: now[0])
    a = ('customer', 'agent', 'key')
    closed = []
    async def create(sid, creating): return {}, 'sid'
    async def close(sid): closed.append(sid)
    await manager.request(a, initialize=True, send=create, close=close)
    with pytest.raises(SessionUnavailable):
        await manager.request(('other', 'agent', 'key'), initialize=True, send=create, close=close)
    now[0] = 3
    async def failing_close(sid): raise RuntimeError('unavailable')
    assert await manager.reap(failing_close) == 1
    with pytest.raises(SessionUnavailable):
        await manager.request(('other', 'agent', 'key'), initialize=True, send=create, close=close)
    assert await manager.reap(close) == 0 and closed == ['sid']
    await manager.request(('other', 'agent', 'key'), initialize=True, send=create, close=close)
    assert await manager.reap(close, all_sessions=True) == 0


@pytest.mark.asyncio
async def test_no_replay_after_expiry_or_uncertain_failure():
    manager = UpstreamSessions()
    scope = ('customer', 'agent', 'key')
    calls = []
    async def create(sid, creating): return {}, 'sid'
    async def close(sid): pass
    await manager.request(scope, initialize=True, send=create, close=close)
    async def expired(sid, creating):
        calls.append('sent')
        raise UpstreamSessionExpired()
    with pytest.raises(SessionUnavailable):
        await manager.request(scope, initialize=False, send=expired, close=close)
    assert calls == ['sent']
    with pytest.raises(SessionUnavailable):
        await manager.request(scope, initialize=False, send=expired, close=close)
    assert calls == ['sent']


@pytest.mark.asyncio
async def test_same_scope_is_serialized_and_different_scopes_do_not_share_state():
    manager = UpstreamSessions()
    scope = ('customer', 'agent', 'key')
    active = 0
    peak = 0
    async def close(sid): pass
    async def create(sid, creating): return {}, 'sid'
    await manager.request(scope, initialize=True, send=create, close=close)
    async def work(sid, creating):
        nonlocal active, peak
        active += 1
        peak = max(active, peak)
        await asyncio.sleep(0.01)
        active -= 1
        return {}, None
    await asyncio.gather(*(manager.request(scope, initialize=False, send=work, close=close) for _ in range(5)))
    assert peak == 1


@pytest.mark.parametrize('bad', ['', 'has space', 'x\ny', 'x' * 257])
@pytest.mark.asyncio
async def test_invalid_upstream_session_identifiers_are_rejected(bad):
    manager = UpstreamSessions()
    async def close(sid): pass
    async def create(sid, creating): return {}, bad
    with pytest.raises(ValueError):
        await manager.request(('customer', 'agent', 'key'), initialize=True, send=create, close=close)


@pytest.mark.asyncio
async def test_durable_sessions_survive_restart_and_are_closed_before_replacement(tmp_path):
    path = tmp_path/'sessions.db'; scope = ('customer', 'agent', 'key')
    store = UpstreamSessionStore(path, b'k'*32, 'upstream')
    manager = UpstreamSessions(store=store)
    closed = []
    async def close(sid): closed.append(sid)
    async def create(sid, creating): return {}, 'original-sid'
    await manager.request(scope, initialize=True, send=create, close=close)
    restarted = UpstreamSessions(store=UpstreamSessionStore(path, b'k'*32, 'upstream'))
    async def use(sid, creating):
        assert sid == 'original-sid'
        return 'restored', None
    assert await restarted.request(scope, initialize=False, send=use, close=close) == 'restored'
    async def replace(sid, creating): return {}, 'replacement-sid'
    await restarted.request(scope, initialize=True, send=replace, close=close)
    assert closed == ['original-sid']
    assert store.get(scope)['session'] == 'replacement-sid'
    assert await restarted.reap(close, all_sessions=True) == 0
    assert store.get(scope) is None


@pytest.mark.asyncio
async def test_uncertain_initialization_stays_blocked_across_restart(tmp_path):
    path = tmp_path/'sessions.db'; scope = ('customer', 'agent', 'key')
    manager = UpstreamSessions(store=UpstreamSessionStore(path, b'k'*32, 'upstream'))
    async def close(sid): pass
    async def disconnect(sid, creating): raise ConnectionError('unknown outcome')
    with pytest.raises(ConnectionError):
        await manager.request(scope, initialize=True, send=disconnect, close=close)
    restarted = UpstreamSessions(store=UpstreamSessionStore(path, b'k'*32, 'upstream'))
    async def should_not_send(sid, creating): raise AssertionError('must not replay')
    with pytest.raises(SessionUnavailable):
        await restarted.request(scope, initialize=True, send=should_not_send, close=close)
    assert await restarted.reap(close, all_sessions=True) == 1
