"""Bounded, per-identity upstream session lifecycle for a single gateway worker.

EXPERIMENTAL (EG-25): used only behind MCP_UPSTREAM_STATEFUL_EXPERIMENTAL=true.
It stays experimental until restart and interoperability tests against real
stateful upstreams pass; see docs/EG-24-25-PINS-AND-SESSIONS.md.

This module does not route requests itself. Callers must authenticate and
authorize every request before using it, and must never expose upstream IDs.

Every initialization ends in exactly one distinguishable state:
  * created            -> journal 'active'; requests may use the session;
  * not created        -> the upstream answered and established nothing
                          (``SessionNotCreated``, or a success without an id);
                          the journal is cleared and a new initialize may run;
  * created and closed -> creation failed after the upstream issued an id and
                          the close was confirmed (``SessionClosedAfterFailure``);
                          the journal is cleared and a new initialize may run;
  * cleanup pending    -> created, close unconfirmed (``SessionCleanupPending``);
                          journal 'orphaned'; the orphan is closed (confirmed)
                          before any replacement is created;
  * ambiguous          -> any other failure: the outcome is unknown. The
                          'creating' record stays (in memory too) and the
                          initialization is never replayed; operator review.
"""
from __future__ import annotations

import asyncio
import math
import json
import os
from pathlib import Path
import secrets
import time
from dataclasses import dataclass, field


class SessionUnavailable(RuntimeError):
    """The caller needs a fresh initialize or operator intervention.

    ``outcome`` names why: 'ambiguous', 'closed', 'not_created',
    'cleanup_pending', 'expired', 'capacity' or 'initialize_required'."""
    def __init__(self, message, outcome='initialize_required'):
        super().__init__(message)
        self.outcome = outcome


class SessionNotCreated(RuntimeError):
    """Raised by ``send``: the upstream answered initialize and created no session."""


class SessionClosedAfterFailure(RuntimeError):
    """Raised by ``send``: initialization failed after the upstream issued a
    session, and that session's closure was confirmed."""


class UpstreamSessionExpired(RuntimeError):
    """The upstream has rejected a previously established session."""


class SessionCleanupPending(RuntimeError):
    """An upstream session was created but could not yet be safely closed."""
    def __init__(self, session):
        super().__init__('Upstream session requires cleanup')
        self.session = session


async def close_upstream_session(client, cfg, session):
    """Confirm termination without following redirects or replaying cookies."""
    async with asyncio.timeout(cfg.mcp_upstream_timeout_seconds):
        response = await client.delete(cfg.upstream_url,
            headers={'MCP-Session-Id': session, 'MCP-Protocol-Version': '2025-11-25', 'Cookie': ''},
            follow_redirects=False)
        if response.status_code not in (200, 202, 204, 404, 405):
            raise RuntimeError('Upstream session cleanup failed')


def configured_sessions(data_dir, upstream_url, epoch, key_file):
    """Load the durable manager and fail closed if its journal disappeared."""
    from interceptor.upstream_session_store import UpstreamSessionStore
    root = Path(data_dir)
    if not isinstance(epoch, str) or not epoch:
        raise ValueError('Recovery epoch is required')
    journal = root/'upstream-sessions.db'
    marker = root/'upstream-sessions-required.json'
    if marker.is_symlink() or journal.is_symlink():
        raise RuntimeError('Session state cannot be a symbolic link')
    if marker.exists() and not journal.exists():
        raise RuntimeError('Upstream session journal is missing; operator review required')
    store = UpstreamSessionStore(journal, Path(key_file).read_bytes(), upstream_url + '\0' + epoch)
    manager = UpstreamSessions(store=store)
    if marker.exists():
        if json.loads(marker.read_text()).get('journal_id') != store.journal_id:
            raise RuntimeError('Upstream session journal identity changed; operator review required')
    else:
        temp = root/('.upstream-marker-' + secrets.token_hex(8))
        fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, 'w') as output:
                json.dump({'journal_id':store.journal_id}, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temp, marker)
        finally:
            if temp.exists():
                temp.unlink()
    return manager


@dataclass
class _Entry:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    session: str | None = None
    deadline: float = 0
    users: int = 0
    ready: bool = False
    journal_state: str | None = None


class UpstreamSessions:
    """Serialize each identity's requests and bound retained session state.

    `send` and `close` callbacks are supplied by the caller. No tool request is
    retried; uncertain network outcomes must propagate to the original caller.
    """
    def __init__(self, *, max_sessions=128, ttl_seconds=3600, clock=None, store=None):
        if (type(max_sessions) is not int or max_sessions < 1
                or not isinstance(ttl_seconds, (int, float)) or not math.isfinite(ttl_seconds) or ttl_seconds <= 0):
            raise ValueError('Invalid upstream session limits')
        self.max_sessions = max_sessions
        self.ttl_seconds = ttl_seconds
        self.store = store
        self.clock = clock or (time.time if store else time.monotonic)
        self._entries = {}
        self._guard = asyncio.Lock()
        if store is not None:
            records = store.records()
            if len(records) > max_sessions:
                raise SessionUnavailable('Persisted upstream sessions exceed capacity', 'capacity')
            for key, record in records.items():
                sid = record['session']
                if sid is not None:
                    self._validate_id(sid)
                self._entries[key] = _Entry(session=sid, deadline=record['expires'],
                    ready=record['state'] == 'active', journal_state=record['state'])

    async def _reserve(self, scope):
        if not isinstance(scope, tuple) or len(scope) != 3 or any(not isinstance(x, str) or not x for x in scope):
            raise ValueError('A tenant, agent and authenticated session are required')
        key = self.store.scope_key(scope) if self.store else scope
        async with self._guard:
            entry = self._entries.get(key)
            if entry is None:
                if len(self._entries) >= self.max_sessions:
                    raise SessionUnavailable('Upstream session capacity reached', 'capacity')
                entry = self._entries[key] = _Entry()
            entry.users += 1
            return key, entry

    async def _release(self, key, entry):
        async with self._guard:
            entry.users -= 1
            if not entry.users and entry.session is None and entry.journal_state is None and self._entries.get(key) is entry:
                del self._entries[key]

    @staticmethod
    def _validate_id(value):
        if (not isinstance(value, str) or not 1 <= len(value) <= 256
                or not all(33 <= ord(char) <= 126 for char in value)):
            raise ValueError('Invalid upstream session identifier')
        return value

    def status(self):
        """Counts of retained sessions by state, without identities or IDs:
        'active' (created), 'ambiguous' (creation outcome unknown; operator
        review) and 'orphaned' (created, close not yet confirmed)."""
        counts = {'active': 0, 'ambiguous': 0, 'orphaned': 0}
        for entry in self._entries.values():
            if entry.journal_state == 'creating' and entry.session is None:
                counts['ambiguous'] += 1
            elif entry.journal_state == 'orphaned' or (entry.session and not entry.ready):
                counts['orphaned'] += 1
            elif entry.session:
                counts['active'] += 1
        return counts

    def _forget(self, key, entry):
        """Clear a record whose upstream state is known: closed or never created."""
        if self.store and entry.journal_state:
            self.store.clear_key(key, expected_state=entry.journal_state)
        entry.session = None
        entry.deadline = 0
        entry.ready = False
        entry.journal_state = None

    async def request(self, scope, *, initialize, send, close):
        """Run one authorized request under its identity's session lock.

        `send(session_id, creating)` returns (validated_response, new_session_id).
        While creating it raises SessionNotCreated or SessionClosedAfterFailure
        when the upstream outcome is known, SessionCleanupPending when a created
        session could not be closed; anything else leaves the creation ambiguous.
        `close(session_id)` must confirm the old session is closed or absent.
        """
        key, entry = await self._reserve(scope)
        try:
            async with entry.lock:
                if entry.journal_state == 'creating' and entry.session is None:
                    raise SessionUnavailable('Unknown upstream initialization outcome requires review', 'ambiguous')
                if entry.session and (initialize or self.clock() >= entry.deadline):
                    await close(entry.session)    # confirmed, or raises and nothing changes
                    self._forget(key, entry)
                if not initialize and (not entry.session or not entry.ready):
                    raise SessionUnavailable('Initialize a new upstream session')
                if initialize:
                    # Intent before initialization, in memory as well as in the
                    # journal: an unknown outcome is never replayed.
                    if self.store:
                        self.store.begin(scope)
                    entry.journal_state = 'creating'
                try:
                    response, new_session = await send(entry.session, initialize)
                except SessionCleanupPending as pending:
                    if not initialize:
                        raise
                    entry.session = self._validate_id(pending.session)
                    entry.deadline = 0
                    entry.ready = False
                    if self.store:
                        self.store.activate(scope, entry.session, max(self.clock(), 1), orphaned=True)
                    entry.journal_state = 'orphaned'
                    raise SessionUnavailable('Upstream session requires cleanup', 'cleanup_pending') from None
                except SessionClosedAfterFailure:
                    if not initialize:
                        raise
                    self._forget(key, entry)
                    raise SessionUnavailable('Upstream initialization failed; its session was closed', 'closed') from None
                except SessionNotCreated:
                    if not initialize:
                        raise
                    self._forget(key, entry)
                    raise SessionUnavailable('Upstream did not create a session', 'not_created') from None
                except UpstreamSessionExpired:
                    if initialize:
                        raise SessionUnavailable('Unknown upstream initialization outcome requires review',
                                                 'ambiguous') from None
                    self._forget(key, entry)
                    raise SessionUnavailable('Upstream session expired; initialize again', 'expired') from None
                if initialize:
                    if new_session is None:
                        # A complete answer without a session: nothing to close or reuse.
                        self._forget(key, entry)
                        raise SessionUnavailable('Upstream did not create a session', 'not_created')
                    entry.session = self._validate_id(new_session)
                    entry.deadline = self.clock() + self.ttl_seconds
                    if self.store:
                        self.store.activate(scope, entry.session, entry.deadline)
                    entry.journal_state = 'active'
                    entry.ready = True
                elif new_session is not None and new_session != entry.session:
                    raise ValueError('Upstream changed its session identifier')
                return response
        finally:
            await self._release(key, entry)

    async def reap(self, close, *, all_sessions=False):
        """Close expired or all idle entries; report failures without exposing IDs."""
        async with self._guard:
            scopes = list(self._entries)
        failures = 0
        for scope in scopes:
            async with self._guard:
                entry = self._entries.get(scope)
                if entry is None or entry.users:
                    continue
                if not all_sessions and self.clock() < entry.deadline:
                    continue
                entry.users += 1
            try:
                async with entry.lock:
                    if entry.journal_state == 'creating' and entry.session is None:
                        failures += 1
                        continue
                    if entry.session and (all_sessions or self.clock() >= entry.deadline):
                        try:
                            await close(entry.session)
                        except Exception:
                            failures += 1
                        else:
                            if self.store:
                                self.store.clear_key(scope, expected_state=entry.journal_state)
                            entry.session = None
                            entry.deadline = 0
                            entry.ready = False
                            entry.journal_state = None
            finally:
                await self._release(scope, entry)
        return failures
