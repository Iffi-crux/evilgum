"""Workflow approval bypass prevention & immutable graph binding (N8N-007).

Prevents autonomous AI agents embedded in canvas workflows (e.g. n8n, LangChain)
from making internal tool calls that bypass workflow approval nodes.
Enforces immutable cryptographic binding to workflow templates, run executions,
and visual approval nodes.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from interceptor.approvals import argument_digest
from interceptor.security_storage import ClosingConnection


class WorkflowApprovalError(ValueError):
    """Base exception for workflow approval errors."""


class WorkflowApprovalBypassError(WorkflowApprovalError):
    """Raised when an internal agent attempts to invoke a tool bypassing the workflow approval node."""


class WorkflowApprovalRequired(WorkflowApprovalError):
    """Raised when a workflow-managed tool call lacks the required approval grant."""


class InvalidWorkflowGrantError(WorkflowApprovalError):
    """Raised when a workflow approval grant is invalid, expired, replayed, or mismatched."""


class WorkflowApprovalStore:
    """Durable store for one-time workflow canvas approval grants."""

    def __init__(self, path: Optional[str | Path] = None, clock: Callable[[], float] = time.time):
        self.path = str(path) if path is not None else ":memory:"
        self.clock = clock

        with self._db() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS workflow_approvals (
                    id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    tenant TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resources TEXT NOT NULL,
                    args_digest TEXT NOT NULL,
                    approver TEXT NOT NULL,
                    expires INTEGER NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    consumed_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_wf_approvals_lookup
                    ON workflow_approvals(tenant, workflow_id, run_id);
                """
            )

    def _db(self):
        db = sqlite3.connect(
            self.path, timeout=5, isolation_level=None, factory=ClosingConnection
        )
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def issue_workflow_approval(
        self,
        *,
        tenant: str,
        workflow_id: str,
        run_id: str,
        node_id: str,
        tool: str,
        action: str,
        resources: Dict[str, Any],
        arguments: Dict[str, Any],
        approver: str,
        ttl_seconds: int = 300,
    ) -> Dict[str, Any]:
        """Issues an immutable one-time approval grant for a workflow run."""
        for name, val in [
            ("tenant", tenant),
            ("workflow_id", workflow_id),
            ("run_id", run_id),
            ("node_id", node_id),
            ("tool", tool),
            ("action", action),
            ("approver", approver),
        ]:
            if not isinstance(val, str) or not val:
                raise ValueError(f"{name} is required")

        if not (1 <= ttl_seconds <= 3600):
            raise ValueError("ttl_seconds must be between 1 and 3600")

        token = secrets.token_urlsafe(32)
        grant_id = secrets.token_hex(12)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        now = int(self.clock())
        expires = now + ttl_seconds
        res_json = json.dumps(resources, sort_keys=True, separators=(",", ":"))
        args_dig = argument_digest(arguments)

        with self._db() as db:
            db.execute(
                """
                INSERT INTO workflow_approvals
                    (id, token_hash, tenant, workflow_id, run_id, node_id, tool, action,
                     resources, args_digest, approver, expires, consumed, consumed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)
                """,
                (grant_id, token_hash, tenant, workflow_id, run_id, node_id, tool, action,
                 res_json, args_dig, approver, expires),
            )

        return {
            "grant_id": grant_id,
            "token": token,
            "workflow_id": workflow_id,
            "run_id": run_id,
            "node_id": node_id,
            "tool": tool,
            "action": action,
            "expires_at": expires,
        }

    def consume_workflow_approval(
        self,
        token: str,
        *,
        tenant: str,
        workflow_id: str,
        run_id: str,
        tool: str,
        action: str,
        resources: Dict[str, Any],
        arguments: Dict[str, Any],
    ) -> Tuple[bool, str, Optional[str]]:
        """Atomically validates and consumes a one-time workflow approval grant."""
        if not token or not isinstance(token, str):
            return False, "missing token", None

        token_hash = hashlib.sha256(token.encode()).hexdigest()
        now = int(self.clock())
        res_json = json.dumps(resources, sort_keys=True, separators=(",", ":"))
        args_dig = argument_digest(arguments)

        db = self._db()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """
                SELECT id, tenant, workflow_id, run_id, tool, action, resources, args_digest, expires, consumed
                FROM workflow_approvals
                WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()

            if not row:
                db.rollback()
                return False, "unknown workflow approval grant", None

            grant_id, t, wid, rid, tl, act, res, argd, exp, used = row

            if used:
                db.rollback()
                return False, "workflow approval already consumed", None

            if exp <= now:
                db.rollback()
                return False, "workflow approval grant expired", None

            if (t, wid, rid, tl, act, res, argd) != (tenant, workflow_id, run_id, tool, action, res_json, args_dig):
                db.rollback()
                return False, "coordinates mismatch (workflow_id, run_id, tool, action, resources, or arguments)", None

            changed = db.execute(
                "UPDATE workflow_approvals SET consumed = 1, consumed_at = ? WHERE id = ? AND consumed = 0",
                (now, grant_id),
            ).rowcount

            if changed != 1:
                db.rollback()
                return False, "concurrency race: workflow approval already consumed", None

            db.commit()
            return True, "consumed", grant_id
        finally:
            db.close()

    def status(self, grant_id: str, tenant: str) -> Optional[Dict[str, Any]]:
        with self._db() as db:
            row = db.execute(
                """
                SELECT workflow_id, run_id, node_id, tool, action, approver, expires, consumed, consumed_at
                FROM workflow_approvals
                WHERE id = ? AND tenant = ?
                """,
                (grant_id, tenant),
            ).fetchone()

        if not row:
            return None

        wid, rid, nid, tl, act, approver, exp, used, used_at = row
        return {
            "grant_id": grant_id,
            "tenant": tenant,
            "workflow_id": wid,
            "run_id": rid,
            "node_id": nid,
            "tool": tl,
            "action": act,
            "approver": approver,
            "expires_at": exp,
            "consumed": bool(used),
            "consumed_at": used_at,
        }


class WorkflowApprovalGuard:
    """Enforces that workflow-managed tools cannot bypass canvas approval gates."""

    def __init__(
        self,
        store: WorkflowApprovalStore,
        *,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.store = store
        self.audit = audit

    def enforce(
        self,
        principal: Any,
        tool: str,
        action: str,
        resources: Dict[str, Any],
        arguments: Dict[str, Any],
        headers: Dict[str, str],
        binding: Dict[str, Any],
        audit_sink: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Optional[str]:
        """Evaluates incoming tool call for workflow approval requirements.
        
        Raises WorkflowApprovalBypassError if an internal agent calls an approved tool
        without traversing the visual canvas approval node.
        """
        require_wf_approval = binding.get("require_workflow_approval", False)
        if not require_wf_approval:
            return None

        workflow_id = headers.get("x-evilgum-workflow-id", "")
        run_id = headers.get("x-evilgum-workflow-run-id", "")
        execution_path = headers.get("x-evilgum-execution-path", "workflow_node")
        approval_token = headers.get("x-evilgum-workflow-approval", "")

        tenant = getattr(principal, "tenant_id", "")
        agent = getattr(principal, "agent_id", "")

        sink = audit_sink or self.audit

        if not approval_token:
            if execution_path == "internal_agent":
                if sink is not None:
                    sink({
                        "outcome": "workflow_approval_bypass_blocked",
                        "tenant": tenant,
                        "agent": agent,
                        "tool": tool,
                        "action": action,
                        "workflow_id": workflow_id,
                        "run_id": run_id,
                        "execution_path": "internal_agent",
                        "reason": "direct_agent_bypassed_canvas_approval",
                    })
                raise WorkflowApprovalBypassError(
                    f"Action '{tool}' requires workflow approval node traversal; internal agent call blocked"
                )
            else:
                if sink is not None:
                    sink({
                        "outcome": "workflow_approval_missing",
                        "tenant": tenant,
                        "agent": agent,
                        "tool": tool,
                        "workflow_id": workflow_id,
                        "run_id": run_id,
                    })
                raise WorkflowApprovalRequired(
                    f"Action '{tool}' requires a valid workflow approval token"
                )

        # Validate provided token
        ok, reason, grant_id = self.store.consume_workflow_approval(
            approval_token,
            tenant=tenant,
            workflow_id=workflow_id,
            run_id=run_id,
            tool=tool,
            action=action,
            resources=resources,
            arguments=arguments,
        )

        if not ok:
            if sink is not None:
                sink({
                    "outcome": "workflow_approval_invalid",
                    "tenant": tenant,
                    "agent": agent,
                    "tool": tool,
                    "workflow_id": workflow_id,
                    "run_id": run_id,
                    "reason": reason,
                })
            raise InvalidWorkflowGrantError(f"Workflow approval verification failed: {reason}")

        if sink is not None:
            sink({
                "outcome": "workflow_approval_verified",
                "tenant": tenant,
                "agent": agent,
                "tool": tool,
                "workflow_id": workflow_id,
                "run_id": run_id,
                "grant_id": grant_id,
            })

        return grant_id
