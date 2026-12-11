"""Unified cross-system revocation coordinator (BTS-001).

Propagates emergency containment synchronously across tenant, agent,
session, and tool coordinates into identity lifecycle, delegation lineage,
one-time approvals, fleet epoch synchronization, and downstream adapter grants.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Protocol

from interceptor.security_storage import ClosingConnection


VALID_TARGET_TYPES = {"tenant", "agent", "session", "tool"}


class RevocationError(Exception):
    """Base exception for revocation errors."""


class RevocationActive(RevocationError):
    """Raised when an operation is blocked by an active revocation."""


class RevocationSubscriber(Protocol):
    def on_revocation(self, event: Dict[str, Any]) -> None:
        """Invoked synchronously upon a validated revocation event."""
        ...


def _coordinate(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 512:
        raise ValueError(f"invalid revocation {label}")
    return value


class RevocationCoordinator:
    def __init__(
        self,
        path: Optional[str | Path] = None,
        *,
        identity_registry: Any = None,
        delegations: Any = None,
        approvals: Any = None,
        fleet: Any = None,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.path = str(path) if path is not None else ":memory:"
        self.identity_registry = identity_registry
        self.delegations = delegations
        self.approvals = approvals
        self.fleet = fleet
        self.audit = audit
        self.clock = clock
        self._subscribers: List[RevocationSubscriber] = []

        with self._db() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS cross_system_revocations(
                    id TEXT PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_value TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    revoked_at INTEGER NOT NULL,
                    epoch INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_revocations_lookup
                    ON cross_system_revocations(tenant, target_type, target_value);
                """
            )

    def _db(self):
        db = sqlite3.connect(
            self.path, timeout=5, isolation_level=None, factory=ClosingConnection
        )
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def register_subscriber(self, subscriber: RevocationSubscriber) -> None:
        if subscriber not in self._subscribers:
            self._subscribers.append(subscriber)

    def revoke(
        self,
        tenant: str,
        target_type: str,
        target_value: str,
        *,
        reason: str = "",
    ) -> Dict[str, Any]:
        tenant = _coordinate(tenant, "tenant")
        if target_type not in VALID_TARGET_TYPES:
            raise ValueError(f"target_type must be one of {sorted(VALID_TARGET_TYPES)}")
        target_value = _coordinate(target_value, "target_value")
        if target_type == "tenant" and target_value != tenant:
            target_value = tenant

        now = int(self.clock())
        revocation_id = str(uuid.uuid4())
        propagated: List[str] = []

        with self._db() as db:
            row = db.execute(
                "SELECT COALESCE(MAX(epoch), 0) FROM cross_system_revocations"
            ).fetchone()
            epoch = (row[0] if row else 0) + 1
            db.execute(
                """
                INSERT INTO cross_system_revocations
                    (id, tenant, target_type, target_value, reason, revoked_at, epoch)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (revocation_id, tenant, target_type, target_value, reason, now, epoch),
            )

        # 1. Identity Registry propagation
        if self.identity_registry is not None:
            if target_type == "agent":
                self.identity_registry.offboard(tenant, target_value)
                propagated.append("identity_registry")
            elif target_type == "tenant":
                if hasattr(self.identity_registry, "offboard_tenant"):
                    self.identity_registry.offboard_tenant(tenant)
                propagated.append("identity_registry")

        # 2. Delegation Authority propagation
        if self.delegations is not None:
            if target_type == "agent":
                self.delegations.revoke_subject(tenant, target_value)
                propagated.append("delegations")
            elif target_type == "session":
                if hasattr(self.delegations, "revoke_session"):
                    self.delegations.revoke_session(tenant, target_value)
                propagated.append("delegations")
            elif target_type == "tenant":
                if hasattr(self.delegations, "revoke_tenant"):
                    self.delegations.revoke_tenant(tenant)
                propagated.append("delegations")

        # 3. Approval Store propagation
        if self.approvals is not None:
            self.approvals.emergency_revoke(tenant, target_type, target_value)
            if target_type == "agent":
                self.approvals.revoke_agent_approvals(tenant, target_value)
            propagated.append("approvals")

        # 4. Fleet epoch propagation
        if self.fleet is not None:
            fleet_subject = f"{target_type}:{target_value}"
            self.fleet.revoke(tenant, fleet_subject)
            propagated.append("fleet")

        # 5. Downstream adapter / subscriber notifications
        event = {
            "id": revocation_id,
            "tenant": tenant,
            "target_type": target_type,
            "target_value": target_value,
            "reason": reason,
            "revoked_at": now,
            "epoch": epoch,
        }
        for sub in self._subscribers:
            sub.on_revocation(event)
            propagated.append(f"subscriber:{getattr(sub, '__class__', type(sub)).__name__}")

        # 6. Audit logging
        if self.audit is not None:
            self.audit({
                "outcome": "cross_system_revocation",
                "revocation_id": revocation_id,
                "tenant": tenant,
                "target_type": target_type,
                "target_value": target_value,
                "epoch": epoch,
                "reason": reason,
                "propagated_systems": propagated,
            })

        return {
            "revocation_id": revocation_id,
            "tenant": tenant,
            "target_type": target_type,
            "target_value": target_value,
            "reason": reason,
            "revoked_at": now,
            "epoch": epoch,
            "propagated_systems": propagated,
        }

    def is_revoked(
        self,
        tenant: str,
        agent: Optional[str] = None,
        session_id: Optional[str] = None,
        tool: Optional[str] = None,
    ) -> bool:
        if not tenant:
            return False

        conditions = ["(tenant=? AND target_type='tenant')"]
        params: List[Any] = [tenant]

        if agent:
            conditions.append("(tenant=? AND target_type='agent' AND target_value=?)")
            params.extend([tenant, agent])

        if session_id:
            conditions.append("(tenant=? AND target_type='session' AND target_value=?)")
            params.extend([tenant, session_id])

        if tool:
            conditions.append("(tenant=? AND target_type='tool' AND target_value=?)")
            params.extend([tenant, tool])

        query = f"SELECT 1 FROM cross_system_revocations WHERE {' OR '.join(conditions)} LIMIT 1"

        with self._db() as db:
            row = db.execute(query, params).fetchone()
            return row is not None

    def check_revocation(
        self,
        tenant: str,
        agent: Optional[str] = None,
        session_id: Optional[str] = None,
        tool: Optional[str] = None,
    ) -> None:
        if self.is_revoked(tenant, agent=agent, session_id=session_id, tool=tool):
            raise RevocationActive(
                f"emergency revocation active for coordinates (tenant={tenant}, agent={agent}, session={session_id}, tool={tool})"
            )

    def list_revocations(self, tenant: str, limit: int = 100) -> List[Dict[str, Any]]:
        tenant = _coordinate(tenant, "tenant")
        with self._db() as db:
            rows = db.execute(
                """
                SELECT id, tenant, target_type, target_value, reason, revoked_at, epoch
                FROM cross_system_revocations
                WHERE tenant=?
                ORDER BY epoch DESC
                LIMIT ?
                """,
                (tenant, max(1, min(limit, 1000))),
            ).fetchall()

        return [
            {
                "id": r[0],
                "tenant": r[1],
                "target_type": r[2],
                "target_value": r[3],
                "reason": r[4],
                "revoked_at": r[5],
                "epoch": r[6],
            }
            for r in rows
        ]

