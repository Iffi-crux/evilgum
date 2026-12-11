"""Encrypted durable journal for experimental upstream MCP sessions.

The caller must hold the gateway's single-worker lock. A creating record is
written before upstream initialization, so a crash cannot silently replay an
initialization whose outcome is unknown.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
from pathlib import Path
import sqlite3
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class SessionJournalError(RuntimeError):
    pass


class UpstreamSessionStore:
    def __init__(self, path, key: bytes, upstream_id: str):
        if not isinstance(key, bytes) or len(key) < 32 or not isinstance(upstream_id, str) or not upstream_id:
            raise ValueError('A strong key and upstream identity are required')
        target = Path(path)
        if target.is_symlink():
            raise ValueError('Session journal cannot be a symbolic link')
        self.path = str(target)
        self._key = hmac.new(key, b'evilgum-upstream-sessions-encryption-v1', hashlib.sha256).digest()
        self._index_key = hmac.new(key, b'evilgum-upstream-sessions-index-v1', hashlib.sha256).digest()
        self._upstream = hashlib.sha256(upstream_id.encode()).hexdigest()
        if not target.exists():
            fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        db = self._connect()
        try:
            with db:
                db.execute('''CREATE TABLE IF NOT EXISTS session_journal_metadata (
                    id INTEGER PRIMARY KEY CHECK(id=1), upstream TEXT NOT NULL, key_check TEXT NOT NULL,
                    journal_id TEXT NOT NULL)''')
                check = hmac.new(self._index_key, b'journal-key-check', hashlib.sha256).hexdigest()
                row = db.execute('SELECT upstream,key_check,journal_id FROM session_journal_metadata WHERE id=1').fetchone()
                if row is None:
                    self.journal_id = secrets.token_hex(16)
                    db.execute('INSERT INTO session_journal_metadata VALUES (1,?,?,?)', (self._upstream, check, self.journal_id))
                elif row[0] != self._upstream or not hmac.compare_digest(row[1], check):
                    raise SessionJournalError('Session journal key or upstream changed')
                else:
                    self.journal_id = row[2]
                db.execute('''CREATE TABLE IF NOT EXISTS upstream_sessions (
                    scope TEXT PRIMARY KEY, upstream TEXT NOT NULL, state TEXT NOT NULL,
                    expires REAL NOT NULL, encrypted BLOB)''')
        finally:
            db.close()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA busy_timeout=10000')
        return db

    def _scope(self, scope):
        if not isinstance(scope, tuple) or len(scope) != 3 or any(not isinstance(x, str) or not x for x in scope):
            raise ValueError('A tenant, agent and authenticated session are required')
        value = json.dumps(scope, ensure_ascii=True, separators=(',', ':')).encode()
        return hmac.new(self._index_key, b'scope:' + value, hashlib.sha256).hexdigest()

    def scope_key(self, scope):
        return self._scope(scope)

    def _encrypt(self, scope_hash, session):
        if (not isinstance(session, str) or not 1 <= len(session) <= 256
                or not all(33 <= ord(c) <= 126 for c in session)):
            raise ValueError('Invalid upstream session identifier')
        nonce = os.urandom(12)
        aad = (self._upstream + ':' + scope_hash).encode()
        return nonce + AESGCM(self._key).encrypt(nonce, session.encode(), aad)

    def _decrypt(self, scope_hash, value):
        if not isinstance(value, bytes) or len(value) < 29:
            raise SessionJournalError('Invalid encrypted session record')
        try:
            return AESGCM(self._key).decrypt(value[:12], value[12:],
                (self._upstream + ':' + scope_hash).encode()).decode('ascii')
        except Exception:
            raise SessionJournalError('Unable to authenticate upstream session record') from None

    def begin(self, scope):
        """Persist intent before initialize; do not replay an unknown outcome."""
        ident = self._scope(scope)
        db = self._connect()
        try:
            with db:
                try:
                    db.execute('INSERT INTO upstream_sessions VALUES (?, ?, ?, ?, NULL)',
                               (ident, self._upstream, 'creating', time.time()))
                except sqlite3.IntegrityError:
                    raise SessionJournalError('Existing upstream session requires review or cleanup') from None
        finally:
            db.close()

    def activate(self, scope, session, expires, *, orphaned=False):
        ident = self._scope(scope)
        if not isinstance(expires, (int, float)) or not math.isfinite(expires) or expires <= 0:
            raise ValueError('Invalid upstream session expiry')
        encrypted = self._encrypt(ident, session)
        db = self._connect()
        try:
            with db:
                cursor = db.execute("UPDATE upstream_sessions SET state=?, expires=?, encrypted=? WHERE scope=? AND upstream=? AND state='creating'",
                    ('orphaned' if orphaned else 'active', expires, encrypted, ident, self._upstream))
                if cursor.rowcount != 1:
                    raise SessionJournalError('Upstream session journal changed')
        finally:
            db.close()

    def get(self, scope):
        ident = self._scope(scope)
        return self._get_key(ident)

    def _get_key(self, ident):
        db = self._connect()
        try:
            row = db.execute('SELECT upstream,state,expires,encrypted FROM upstream_sessions WHERE scope=?', (ident,)).fetchone()
        finally:
            db.close()
        if row is None:
            return None
        upstream, state, expires, encrypted = row
        if (upstream != self._upstream or state not in ('creating', 'active', 'orphaned')
                or not isinstance(expires, (int, float)) or not math.isfinite(expires) or expires <= 0):
            raise SessionJournalError('Unexpected upstream session journal record')
        if state == 'creating':
            if encrypted is not None:
                raise SessionJournalError('Invalid upstream session journal state')
            return {'state': state, 'expires': expires, 'session': None}
        return {'state': state, 'expires': expires, 'session': self._decrypt(ident, encrypted)}

    def records(self):
        """Return authenticated records keyed by opaque identity hashes."""
        db = self._connect()
        try:
            keys = [row[0] for row in db.execute('SELECT scope FROM upstream_sessions')]
        finally:
            db.close()
        return {key: self._get_key(key) for key in keys}

    def clear(self, scope, *, expected_state):
        """Only call after confirmed upstream closure or explicit operator resolution."""
        if expected_state not in ('creating', 'active', 'orphaned'):
            raise ValueError('Invalid expected state')
        ident = self._scope(scope)
        self.clear_key(ident, expected_state=expected_state)

    def clear_key(self, ident, *, expected_state):
        if expected_state not in ('creating', 'active', 'orphaned'):
            raise ValueError('Invalid expected state')
        db = self._connect()
        try:
            with db:
                cursor = db.execute('DELETE FROM upstream_sessions WHERE scope=? AND upstream=? AND state=?',
                                    (ident, self._upstream, expected_state))
                if cursor.rowcount != 1:
                    raise SessionJournalError('Upstream session journal changed')
        finally:
            db.close()
