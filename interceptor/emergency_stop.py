"""The single emergency-stop decision for the data plane (EG-07).

An emergency stop (operator containment, phase 32) is recorded durably in the
approval store and, where configured, in the cross-system revocation coordinator.
This module is the one place that decides whether a request may still reach the
upstream. ``proxy`` asks it twice for every request: before any other work (so a
stopped caller causes no WAF, pin re-observation or upstream traffic) and again
synchronously immediately before dispatch, with no await in between, so a stop
recorded while the request was being checked is still honoured.

Coverage (specified in docs/EG-07-10 in the enterprise repository):

* **tenant, agent and session stops** cover every method the gateway would
  forward: tools/list, tools/call, resources/list, resources/templates/list,
  resources/read, prompts/list, prompts/get, initialize, ping and notifications.
  The request is refused before dispatch; nothing reaches the upstream.
* **tool stops** cover tools/call of that tool (refused) and tools/list (the tool
  is hidden). Resources and prompts are not tools and are not covered by a tool
  stop: stop the agent or the workspace for those.
* **gateway-answered discovery** (server/discover, the legacy initialize bridge)
  carries no upstream data. It is refused too under a principal-wide stop, so a
  client sees the stop at once instead of a cached, working-looking session.
* **calls already dispatched** when the stop is recorded are not interrupted (the
  side effect may already have happened); they finish, their outcome is recorded
  as usual, and the stop acknowledgement reports how many there were.
* **recovery administration** (/admin/security/*: list, lift, revoke) is never
  covered; operators can always inspect and lift a stop.
* **all enforcement modes**: a stop is containment, not policy. It refuses in
  enforce, shadow and off alike.
* **fail closed**: if the stop store cannot be read, the request is refused.

Every refusal writes one terminal audit record (``deny_emergency_stop`` or the
refusal ``emergency_stop_unavailable``) through the EG-16 mechanism.
"""
from __future__ import annotations

import threading
from typing import Any, Iterable, Optional, Set

PRINCIPAL_KINDS = ("tenant", "agent", "session")
REASON = "emergency_stop"
UNAVAILABLE = "emergency_stop_unavailable"


class StopUnavailable(Exception):
    """The stop store could not be read: the request must not be forwarded."""


def _sources(deps):
    runtime = getattr(deps, "runtime_security", None)
    approvals = getattr(runtime, "approvals", None)
    coordinator = getattr(deps, "revocation_coordinator", None) or getattr(runtime, "revocation_coordinator", None)
    return approvals, coordinator


def configured(deps) -> bool:
    approvals, coordinator = _sources(deps)
    return approvals is not None or coordinator is not None


def active_stop(deps, principal, tools: Iterable[str] = ()) -> Optional[str]:
    """The kind of the stop covering this caller (and any of ``tools``), or None.

    Raises StopUnavailable when a configured stop store cannot be read."""
    approvals, coordinator = _sources(deps)
    if approvals is None and coordinator is None:
        return None
    tenant = principal.tenant_id
    agent = principal.agent_id
    session = getattr(principal, "session_id", None) or None
    tools = [t for t in tools if isinstance(t, str) and t]
    try:
        if approvals is not None:
            lookup = getattr(approvals, "active_stop", None)
            if lookup is not None:
                kind = lookup(tenant, agent, session, tools)
            else:   # an approval store without the typed lookup: the boolean form
                kind = ("tenant" if approvals.is_revoked(tenant, agent, None, session=session) else None)
                if kind is None and any(approvals.is_revoked(tenant, agent, t, session=session) for t in tools):
                    kind = "tool"
            if kind is not None:
                return kind
        if coordinator is not None:
            if coordinator.is_revoked(tenant, agent=agent, session_id=session):
                return "principal"   # coordinator revocation of the tenant, agent or session
            for tool in tools:
                if coordinator.is_revoked(tenant, tool=tool):
                    return "tool"
    except Exception as exc:
        raise StopUnavailable(exc.__class__.__name__) from None
    return None


def stopped_tools(deps, principal, names: Iterable[str]) -> Set[str]:
    """The listed tools under a tool stop (hidden from tools/list). Raises StopUnavailable."""
    names = [n for n in names if isinstance(n, str) and n]
    approvals, coordinator = _sources(deps)
    stopped: Set[str] = set()
    try:
        if approvals is not None:
            listed = getattr(approvals, "stopped_tools", None)
            if listed is not None:
                stopped |= set(listed(principal.tenant_id)) & set(names)
            else:
                stopped |= {n for n in names if approvals.is_revoked(principal.tenant_id, "\x00", n)}
        if coordinator is not None:
            stopped |= {n for n in names if coordinator.is_revoked(principal.tenant_id, tool=n)}
    except Exception as exc:
        raise StopUnavailable(exc.__class__.__name__) from None
    return stopped


class InFlight:
    """Covered calls that passed the final stop check and have not finished, per tenant.

    Counted in this process; the stop acknowledgement reports the number so an
    operator knows how many calls were already on their way when the stop landed."""

    def __init__(self):
        self._lock = threading.Lock()
        self._count = {}

    def begin(self, tenant: str) -> str:
        with self._lock:
            self._count[tenant] = self._count.get(tenant, 0) + 1
        return tenant

    def end(self, tenant: Optional[str]) -> None:
        if tenant is None:
            return
        with self._lock:
            left = self._count.get(tenant, 0) - 1
            if left > 0:
                self._count[tenant] = left
            else:
                self._count.pop(tenant, None)

    def count(self, tenant: str) -> int:
        with self._lock:
            return self._count.get(tenant, 0)


def in_flight(deps) -> InFlight:
    tracker = getattr(deps, "_emergency_in_flight", None)
    if tracker is None:
        tracker = InFlight()
        setattr(deps, "_emergency_in_flight", tracker)
    return tracker
