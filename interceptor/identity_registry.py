"""Durable, tenant-scoped agent lifecycle enforcement.

The identity provider proves who an agent is.  This registry lets an EvilGum
operator immediately disable that identity at the gateway boundary, including
discovery and initialization requests, without waiting for its JWT to expire.
"""
from __future__ import annotations

import asyncio
import sqlite3
import threading
import time
from pathlib import Path

from interceptor.security_storage import ClosingConnection


class IdentityDisabled(Exception):
    """The authenticated identity is disabled or is using a pre-reinstatement token."""


_MISS = object()


class IdentityRegistry:
    """cache_ttl: seconds a lifecycle row may be served from memory. Writes made
    through this object (offboard, offboard_tenant, reinstate) invalidate the
    cache before they return, so an operator action in this worker takes effect
    on the very next request. Writes by another process are visible within
    cache_ttl. cache_ttl=0 disables caching."""

    def __init__(self, path: str | Path, clock=time.time, *, cache_ttl: float = 2.0,
                 cache_max_entries: int = 10_000):
        self.path = str(path)
        self.clock = clock
        if cache_ttl < 0 or cache_max_entries < 1:
            raise ValueError("invalid identity cache settings")
        self.cache_ttl = cache_ttl
        self.cache_max_entries = cache_max_entries
        self._cache: dict = {}
        self._generation = 0
        self._cache_lock = threading.Lock()
        with self._db() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS identity_lifecycle(
                tenant TEXT NOT NULL,
                agent TEXT NOT NULL,
                disabled INTEGER NOT NULL,
                token_not_before INTEGER NOT NULL,
                updated INTEGER NOT NULL,
                PRIMARY KEY(tenant, agent))"""
            )

    def _db(self):
        db = sqlite3.connect(
            self.path, timeout=5, isolation_level=None, factory=ClosingConnection
        )
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def _coordinate(value: str, label: str) -> str:
        if not isinstance(value, str) or not value or len(value) > 512:
            raise ValueError(f"invalid {label}")
        return value

    def offboard(self, tenant: str, agent: str) -> None:
        tenant = self._coordinate(tenant, "tenant")
        agent = self._coordinate(agent, "agent")
        now = int(self.clock())
        with self._db() as db:
            db.execute(
                """INSERT INTO identity_lifecycle VALUES(?,?,?,?,?)
                ON CONFLICT(tenant,agent) DO UPDATE SET
                  disabled=1, token_not_before=excluded.token_not_before,
                  updated=excluded.updated""",
                (tenant, agent, 1, now, now),
            )
        self.invalidate()

    def offboard_tenant(self, tenant: str) -> None:
        tenant = self._coordinate(tenant, "tenant")
        now = int(self.clock())
        with self._db() as db:
            db.execute(
                """UPDATE identity_lifecycle
                SET disabled=1, token_not_before=?, updated=?
                WHERE tenant=?""",
                (now, now, tenant),
            )
            db.execute(
                """INSERT INTO identity_lifecycle VALUES(?,?,?,?,?)
                ON CONFLICT(tenant,agent) DO UPDATE SET
                  disabled=1, token_not_before=excluded.token_not_before,
                  updated=excluded.updated""",
                (tenant, "*", 1, now, now),
            )
        self.invalidate()

    def reinstate(self, tenant: str, agent: str) -> None:
        """Enable an identity while invalidating every token issued up to now."""
        tenant = self._coordinate(tenant, "tenant")
        agent = self._coordinate(agent, "agent")
        now = int(self.clock())
        with self._db() as db:
            db.execute(
                """INSERT INTO identity_lifecycle VALUES(?,?,?,?,?)
                ON CONFLICT(tenant,agent) DO UPDATE SET
                  disabled=0, token_not_before=excluded.token_not_before,
                  updated=excluded.updated""",
                (tenant, agent, 0, now, now),
            )
        self.invalidate()

    def invalidate(self) -> None:
        """Drop every cached lifecycle row (call after any out-of-band write)."""
        with self._cache_lock:
            self._generation += 1
            self._cache.clear()

    def _cached(self, key):
        if self.cache_ttl <= 0:
            return _MISS
        hit = self._cache.get(key)
        if hit is None or time.monotonic() >= hit[0]:
            return _MISS
        return hit[1]

    def _lookup(self, tenant: str, agent: str):
        key = (tenant, agent)
        row = self._cached(key)
        if row is not _MISS:
            return row
        generation = self._generation
        with self._db() as db:
            row = db.execute(
                """SELECT disabled, token_not_before FROM identity_lifecycle
                WHERE tenant=? AND (agent=? OR agent='*')
                ORDER BY disabled DESC, token_not_before DESC LIMIT 1""",
                (tenant, agent),
            ).fetchone()
        row = tuple(row) if row is not None else None
        if self.cache_ttl > 0:
            with self._cache_lock:
                # A write that raced this read invalidated the generation; the
                # possibly stale row is not cached.
                if generation == self._generation:
                    if len(self._cache) >= self.cache_max_entries:
                        now = time.monotonic()
                        for stale in [k for k, v in self._cache.items() if v[0] <= now]:
                            del self._cache[stale]
                        if len(self._cache) >= self.cache_max_entries:
                            self._cache.clear()
                    self._cache[key] = (time.monotonic() + self.cache_ttl, row)
        return row

    @staticmethod
    def _decide(row, issued_at: int) -> None:
        if row is None:
            return
        disabled, token_not_before = row
        if disabled:
            raise IdentityDisabled("identity is disabled")
        if issued_at <= token_not_before:
            raise IdentityDisabled("fresh identity token required")

    def authorize(self, tenant: str, agent: str, issued_at: int) -> None:
        tenant = self._coordinate(tenant, "tenant")
        agent = self._coordinate(agent, "agent")
        if type(issued_at) is not int:
            raise IdentityDisabled("token issued-at claim required")
        self._decide(self._lookup(tenant, agent), issued_at)

    async def authorize_async(self, tenant: str, agent: str, issued_at: int) -> None:
        """authorize() without blocking the event loop: a cache hit is decided
        inline; a miss runs the SQLite read on a worker thread."""
        tenant = self._coordinate(tenant, "tenant")
        agent = self._coordinate(agent, "agent")
        if type(issued_at) is not int:
            raise IdentityDisabled("token issued-at claim required")
        row = self._cached((tenant, agent))
        if row is _MISS:
            row = await asyncio.to_thread(self._lookup, tenant, agent)
        self._decide(row, issued_at)
