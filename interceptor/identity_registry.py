"""Durable, tenant-scoped agent lifecycle enforcement.

The identity provider proves who an agent is.  This registry lets an EvilGum
operator immediately disable that identity at the gateway boundary, including
discovery and initialization requests, without waiting for its JWT to expire.
"""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from interceptor.security_storage import ClosingConnection


class IdentityDisabled(Exception):
    """The authenticated identity is disabled or is using a pre-reinstatement token."""


class IdentityRegistry:
    def __init__(self, path: str | Path, clock=time.time):
        self.path = str(path)
        self.clock = clock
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

    def authorize(self, tenant: str, agent: str, issued_at: int) -> None:
        tenant = self._coordinate(tenant, "tenant")
        agent = self._coordinate(agent, "agent")
        if type(issued_at) is not int:
            raise IdentityDisabled("token issued-at claim required")
        with self._db() as db:
            row = db.execute(
                """SELECT disabled, token_not_before FROM identity_lifecycle
                WHERE tenant=? AND (agent=? OR agent='*')
                ORDER BY disabled DESC, token_not_before DESC LIMIT 1""",
                (tenant, agent),
            ).fetchone()
        if row is None:
            return
        disabled, token_not_before = row
        if disabled:
            raise IdentityDisabled("identity is disabled")
        if issued_at <= token_not_before:
            raise IdentityDisabled("fresh identity token required")

