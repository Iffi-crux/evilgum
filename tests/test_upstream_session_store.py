import sqlite3
import time

import pytest

from interceptor.upstream_session_store import SessionJournalError, UpstreamSessionStore
from interceptor.upstream_sessions import configured_sessions


def test_durable_encrypted_sessions_are_bound_to_identity_and_upstream(tmp_path):
    path = tmp_path/'sessions.db'
    scope = ('customer-secret', 'agent-secret', 'credential-secret')
    store = UpstreamSessionStore(path, b'k'*32, 'https://private.example/mcp')
    store.begin(scope)
    assert store.get(scope)['state'] == 'creating'
    with pytest.raises(SessionJournalError):
        store.begin(scope)
    store.activate(scope, 'server-session-secret', time.time()+60)
    reopened = UpstreamSessionStore(path, b'k'*32, 'https://private.example/mcp')
    assert reopened.get(scope)['session'] == 'server-session-secret'
    assert reopened.get(('other', scope[1], scope[2])) is None
    with pytest.raises(SessionJournalError):
        UpstreamSessionStore(path, b'k'*32, 'https://different.example/mcp')
    with pytest.raises(SessionJournalError):
        UpstreamSessionStore(path, b'z'*32, 'https://private.example/mcp')
    raw = path.read_bytes()
    for value in (b'customer-secret', b'agent-secret', b'credential-secret', b'server-session-secret', b'private.example'):
        assert value not in raw
    with pytest.raises(SessionJournalError):
        reopened.clear(scope, expected_state='creating')
    reopened.clear(scope, expected_state='active')
    assert reopened.get(scope) is None


def test_failed_creation_remains_blocked_and_tampering_is_detected(tmp_path):
    path = tmp_path/'sessions.db'; scope = ('tenant', 'agent', 'key')
    store = UpstreamSessionStore(path, b'k'*32, 'upstream')
    store.begin(scope)
    reopened = UpstreamSessionStore(path, b'k'*32, 'upstream')
    assert reopened.get(scope)['state'] == 'creating'
    with pytest.raises(SessionJournalError):
        reopened.begin(scope)
    reopened.activate(scope, 'sensitive-session', time.time()+60, orphaned=True)
    assert reopened.get(scope)['state'] == 'orphaned'
    with sqlite3.connect(path) as db:
        db.execute("UPDATE upstream_sessions SET encrypted=?", (b'corrupted' * 5,))
    with pytest.raises(SessionJournalError):
        reopened.get(scope)


def test_rejects_weak_keys_and_symlink_journals(tmp_path):
    with pytest.raises(ValueError):
        UpstreamSessionStore(tmp_path/'a.db', b'short', 'upstream')
    target=tmp_path/'target';target.write_bytes(b'')
    link=tmp_path/'link';link.symlink_to(target)
    with pytest.raises(ValueError):
        UpstreamSessionStore(link, b'k'*32, 'upstream')


def test_configured_session_journal_rejects_loss_replacement_and_epoch_change(tmp_path):
    key=tmp_path/'secret';key.write_bytes(b'k'*32)
    configured_sessions(tmp_path, 'https://upstream.example/mcp', 'epoch-one', key)
    configured_sessions(tmp_path, 'https://upstream.example/mcp', 'epoch-one', key)
    with pytest.raises(SessionJournalError):
        configured_sessions(tmp_path, 'https://upstream.example/mcp', 'epoch-two', key)
    journal=tmp_path/'upstream-sessions.db'
    journal.unlink()
    with pytest.raises(RuntimeError, match='missing'):
        configured_sessions(tmp_path, 'https://upstream.example/mcp', 'epoch-one', key)
    UpstreamSessionStore(journal, b'k'*32, 'https://upstream.example/mcp\0epoch-one')
    with pytest.raises(RuntimeError, match='identity changed'):
        configured_sessions(tmp_path, 'https://upstream.example/mcp', 'epoch-one', key)
