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
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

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
        node_id: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[str]]:
        """Atomically validates and consumes a one-time workflow approval grant.

        node_id, when the caller names its approval node, must match the node
        the grant was issued for."""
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
                SELECT id, tenant, workflow_id, run_id, node_id, tool, action, resources, args_digest, expires, consumed
                FROM workflow_approvals
                WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()

            if not row:
                db.rollback()
                return False, "unknown workflow approval grant", None

            grant_id, t, wid, rid, nid, tl, act, res, argd, exp, used = row

            if used:
                db.rollback()
                return False, "workflow approval already consumed", None

            if exp <= now:
                db.rollback()
                return False, "workflow approval grant expired", None

            if ((t, wid, rid, tl, act, res, argd) != (tenant, workflow_id, run_id, tool, action, res_json, args_dig)
                    or (node_id is not None and nid != node_id)):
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
        node_id = headers.get("x-evilgum-workflow-node-id") or None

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
                        # No "action": it can be a tool-argument value (EG-05).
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
            node_id=node_id,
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


# --- Production wiring -------------------------------------------------------

DEFAULT_ACTION = "tools/call"


class WorkflowApprovalGate:
    """Which tools need a workflow grant, and the exact coordinates a grant binds.

    A tool requires a grant when it is listed in the gateway's workflow-approval
    protection pack or its action-policy binding sets require_workflow_approval.
    Bound tools use the action and resources the action policy extracts;
    other tools bind the action "tools/call" and the resource {"tool": name}.
    The same coordinates are used to issue and to consume a grant, so a grant
    only ever authorizes the exact call (arguments included) it was issued for.
    """

    def __init__(self, store: WorkflowApprovalStore, *, tools: Iterable[str] = (), action_policy: Any = None,
                 audit: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.store = store
        self.tools = frozenset(tools)
        self.action_policy = action_policy
        self.guard = WorkflowApprovalGuard(store, audit=audit)

    def _binding(self, tool: str) -> Any:
        policy = self.action_policy
        if policy is None or not getattr(policy, "enabled", False):
            return None
        return policy.bindings.get(tool)

    def required(self, tool: str, binding: Any = None) -> bool:
        if tool in self.tools:
            return True
        binding = self._binding(tool) if binding is None else binding
        return isinstance(binding, Mapping) and binding.get("require_workflow_approval") is True

    def coordinates(self, tool: str, arguments: Any) -> Tuple[str, Dict[str, str]]:
        if not isinstance(arguments, Mapping):
            raise WorkflowApprovalRequired("tool arguments must be an object")
        if isinstance(self._binding(tool), Mapping):
            from interceptor.action_policy import ActionPolicyError
            try:
                return self.action_policy.coordinates(tool, arguments)
            except ActionPolicyError as exc:
                raise WorkflowApprovalRequired(str(exc)) from None
        return DEFAULT_ACTION, {"tool": tool}

    def enforce(self, principal: Any, tool: str, action: str, resources: Dict[str, Any], arguments: Dict[str, Any],
                headers: Any, binding: Any, audit_sink: Optional[Callable[[Dict[str, Any]], None]] = None) -> Optional[str]:
        """RuntimeSecurity contract: coordinates come from the policy decision."""
        if not self.required(tool, binding if isinstance(binding, Mapping) else None):
            return None
        return self.guard.enforce(principal, tool, action, resources, arguments, headers,
                                  {"require_workflow_approval": True}, audit_sink=audit_sink)

    def enforce_calls(self, principal: Any, tool_calls: List[Dict[str, Any]], headers: Any, *, single: bool,
                      audit_sink: Optional[Callable[[Dict[str, Any]], None]] = None) -> List[Optional[str]]:
        """Gateway dispatch path used when runtime security is not configured."""
        needed = [el for el in tool_calls
                  if isinstance(el.get("params"), Mapping) and self.required(str(el["params"].get("name", "")))]
        if not needed:
            return []
        # One grant authorizes one call; batches would make that ambiguous.
        if not single or len(tool_calls) != 1:
            raise WorkflowApprovalRequired("workflow-approved tools require a single MCP tool call")
        params = needed[0]["params"]
        tool, arguments = str(params.get("name", "")), params.get("arguments", {})
        action, resources = self.coordinates(tool, arguments)
        return [self.enforce(principal, tool, action, resources, dict(arguments), headers, None,
                             audit_sink=audit_sink)]

    def issue(self, *, tenant: str, workflow_id: str, run_id: str, node_id: str, tool: str,
              arguments: Any, approver: str, ttl_seconds: int = 300) -> Dict[str, Any]:
        if not self.required(tool):
            raise WorkflowApprovalError("tool does not require workflow approval")
        action, resources = self.coordinates(tool, arguments)
        grant = self.store.issue_workflow_approval(
            tenant=tenant, workflow_id=workflow_id, run_id=run_id, node_id=node_id, tool=tool, action=action,
            resources=resources, arguments=dict(arguments), approver=approver, ttl_seconds=ttl_seconds)
        return {**grant, "resource_digest": argument_digest(resources), "argument_digest": argument_digest(dict(arguments))}
