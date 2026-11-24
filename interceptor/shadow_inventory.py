"""Shadow Agent Discovery and Unmanaged Activity Inventory (ASK-012).

Compares independent downstream provider audit events against gateway
inventory, identity lifecycle, and coverage records to detect shadow agents,
unmediated bypasses, and untracked tool invocations.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from interceptor.security_storage import ClosingConnection


FINDING_SHADOW_AGENT = "SHADOW_AGENT"
FINDING_UNMEDIATED_BYPASS = "UNMEDIATED_BYPASS"
FINDING_UNTRACKED_TOOL = "UNTRACKED_TOOL"
FINDING_POST_CONSENT_DRIFT = "POST_CONSENT_DRIFT"


@dataclass(frozen=True)
class ShadowFinding:
    id: str
    tenant: str
    finding_type: str
    severity: str
    provider: str
    agent: str
    tool: str
    action: str
    event_id: str
    details: Dict[str, Any]
    created_at: int


class ShadowAgentDetector:
    def __init__(
        self,
        path: Optional[str | Path] = None,
        *,
        identity_registry: Any = None,
        inventory_store: Any = None,
        coverage_ledger: Any = None,
        action_policy: Any = None,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.path = str(path) if path is not None else ":memory:"
        self.identity_registry = identity_registry
        self.inventory_store = inventory_store
        self.coverage_ledger = coverage_ledger
        self.action_policy = action_policy
        self.audit = audit
        self.clock = clock

        with self._db() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS shadow_alerts(
                    id TEXT PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    finding_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    agent TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    action TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_shadow_lookup
                    ON shadow_alerts(tenant, finding_type, created_at);
                """
            )

    def _db(self):
        db = sqlite3.connect(
            self.path, timeout=5, isolation_level=None, factory=ClosingConnection
        )
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _is_known_agent(self, tenant: str, agent: str) -> bool:
        if not agent:
            return False
        # Check IdentityRegistry if available
        if self.identity_registry is not None:
            with self.identity_registry._db() as db:
                row = db.execute(
                    "SELECT 1 FROM identity_lifecycle WHERE tenant=? AND agent=?",
                    (tenant, agent),
                ).fetchone()
                if row is not None:
                    return True

        # Check InventoryStore if available
        if self.inventory_store is not None:
            with self.inventory_store.connect() as db:
                row = db.execute(
                    "SELECT 1 FROM inventory_entities WHERE tenant=? AND kind='agent' AND name=?",
                    (tenant, agent),
                ).fetchone()
                if row is not None:
                    return True

        return False

    def _is_mediated_intent(self, tenant: str, provider: str, intent_id: Optional[str]) -> bool:
        if not intent_id:
            return False
        if self.coverage_ledger is not None:
            row = self.coverage_ledger.db.execute(
                "SELECT 1 FROM coverage_used WHERE intent_id=?", (intent_id,)
            ).fetchone()
            if row is not None:
                return True
        return False

    def _is_tracked_tool(self, tool: str) -> bool:
        if not tool:
            return False
        if self.action_policy is not None and hasattr(self.action_policy, "bindings"):
            return tool in self.action_policy.bindings
        return True

    def reconcile_provider_events(
        self, tenant: str, provider: str, events: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        if not tenant or not isinstance(tenant, str):
            raise ValueError("valid tenant coordinate required")
        if not provider or not isinstance(provider, str):
            raise ValueError("valid provider coordinate required")

        findings: List[ShadowFinding] = []
        verified_mediated = 0
        now = int(self.clock())

        for ev in events:
            event_id = str(ev.get("event_id", uuid.uuid4()))
            agent = str(ev.get("agent", ""))
            tool = str(ev.get("tool", ""))
            action = str(ev.get("action", ""))
            intent_id = ev.get("intent_id")

            # 1. Check for Shadow Agent (completely unregistered identity)
            if not self._is_known_agent(tenant, agent):
                finding = ShadowFinding(
                    id=str(uuid.uuid4()),
                    tenant=tenant,
                    finding_type=FINDING_SHADOW_AGENT,
                    severity="CRITICAL",
                    provider=provider,
                    agent=agent,
                    tool=tool,
                    action=action,
                    event_id=event_id,
                    details={
                        "reason": "Activity observed at downstream provider by unregistered agent identity",
                        "raw_event": ev,
                    },
                    created_at=now,
                )
                findings.append(finding)
                continue

            # 2. Check for Untracked Tool (registered agent using unconfigured tool)
            if not self._is_tracked_tool(tool):
                finding = ShadowFinding(
                    id=str(uuid.uuid4()),
                    tenant=tenant,
                    finding_type=FINDING_UNTRACKED_TOOL,
                    severity="WARNING",
                    provider=provider,
                    agent=agent,
                    tool=tool,
                    action=action,
                    event_id=event_id,
                    details={
                        "reason": f"Tool '{tool}' is not registered in gateway action policy bindings",
                        "raw_event": ev,
                    },
                    created_at=now,
                )
                findings.append(finding)
                continue

            # 3. Check for Unmediated Bypass (registered agent bypassed gateway mediation)
            if not intent_id or not self._is_mediated_intent(tenant, provider, intent_id):
                finding = ShadowFinding(
                    id=str(uuid.uuid4()),
                    tenant=tenant,
                    finding_type=FINDING_UNMEDIATED_BYPASS,
                    severity="CRITICAL",
                    provider=provider,
                    agent=agent,
                    tool=tool,
                    action=action,
                    event_id=event_id,
                    details={
                        "reason": "Known agent performed provider action with no verified gateway intent marker",
                        "raw_event": ev,
                    },
                    created_at=now,
                )
                findings.append(finding)
                continue

            # Verified mediated path
            verified_mediated += 1

        # Persist findings and emit audit alerts
        with self._db() as db:
            for f in findings:
                db.execute(
                    """
                    INSERT INTO shadow_alerts
                        (id, tenant, finding_type, severity, provider, agent, tool, action, event_id, details, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.id,
                        f.tenant,
                        f.finding_type,
                        f.severity,
                        f.provider,
                        f.agent,
                        f.tool,
                        f.action,
                        f.event_id,
                        json.dumps(f.details, sort_keys=True),
                        f.created_at,
                    ),
                )
                if self.audit is not None:
                    self.audit({
                        "outcome": "shadow_agent_alert",
                        "alert_id": f.id,
                        "tenant": f.tenant,
                        "finding_type": f.finding_type,
                        "severity": f.severity,
                        "provider": f.provider,
                        "agent": f.agent,
                        "tool": f.tool,
                        "action": f.action,
                        "event_id": f.event_id,
                        "at": f.created_at,
                    })

        return {
            "tenant": tenant,
            "provider": provider,
            "total_events": len(events),
            "verified_mediated": verified_mediated,
            "shadow_agents_found": sum(1 for f in findings if f.finding_type == FINDING_SHADOW_AGENT),
            "unmediated_bypasses": sum(1 for f in findings if f.finding_type == FINDING_UNMEDIATED_BYPASS),
            "untracked_tools": sum(1 for f in findings if f.finding_type == FINDING_UNTRACKED_TOOL),
            "findings": [asdict(f) for f in findings],
        }

    def list_alerts(
        self,
        tenant: str,
        finding_type: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if not tenant:
            return []
        query = "SELECT id, tenant, finding_type, severity, provider, agent, tool, action, event_id, details, created_at FROM shadow_alerts WHERE tenant=?"
        params: List[Any] = [tenant]

        if finding_type:
            query += " AND finding_type=?"
            params.append(finding_type)

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))

        with self._db() as db:
            rows = db.execute(query, params).fetchall()

        return [
            {
                "id": r[0],
                "tenant": r[1],
                "finding_type": r[2],
                "severity": r[3],
                "provider": r[4],
                "agent": r[5],
                "tool": r[6],
                "action": r[7],
                "event_id": r[8],
                "details": json.loads(r[9]),
                "created_at": r[10],
            }
            for r in rows
        ]

