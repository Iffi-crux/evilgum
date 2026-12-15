"""Least-privilege grants for tools, resources, resource templates and prompts (EG-10).

A role is a list of grant entries. One decision serves discovery (the listings)
and use (the call, read or retrieval), so a caller never sees an item it cannot
use, nor uses one it cannot see.

Entries:

* ``"*"``                                   everything approved in the workspace
* ``"<tool>"``                              that tool (tools/list, tools/call)
* ``"resource:<uri>"``                      that approved exact resource
* ``"resource:*"``                          every approved exact resource
* ``"resource-template:<uriTemplate>"``     reads expanded from that approved template
* ``"resource-template:*"``                 every approved template
* ``"prompt:<name>"`` / ``"prompt:*"``      that prompt / every approved prompt

Before EG-10 any non-empty role could read every approved resource and prompt.
``migrate_roles`` makes that reach explicit, once, for the roles that held it, so
an upgrade neither widens nor narrows anyone (see ``admin.migrate_read_grants``).
Read grants never authorize a tool: a tool whose name carries a reserved prefix
is refused rather than matched against a read grant.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

RESOURCE = "resource:"
TEMPLATE = "resource-template:"
PROMPT = "prompt:"
RESERVED = (TEMPLATE, RESOURCE, PROMPT)   # TEMPLATE first: "resource-template:" is not "resource:"
ALL = "*"
MIGRATION_VERSION = "eg10-read-grants-v1"


def reserved(name: Any) -> bool:
    return isinstance(name, str) and name.startswith(RESERVED)


def tool_allowed(allowed: Iterable[str], tool: Any) -> bool:
    allowed = set(allowed)
    if not isinstance(tool, str) or not tool or reserved(tool):
        return False
    return ALL in allowed or tool in allowed


def _granted(allowed, prefix: str, value: Any) -> bool:
    allowed = set(allowed)
    return isinstance(value, str) and bool(value) and (
        ALL in allowed or prefix + ALL in allowed or prefix + value in allowed)


def resource_allowed(allowed, uri: Any) -> bool:
    return _granted(allowed, RESOURCE, uri)


def template_allowed(allowed, uri_template: Any) -> bool:
    return _granted(allowed, TEMPLATE, uri_template)


def prompt_allowed(allowed, name: Any) -> bool:
    return _granted(allowed, PROMPT, name)


def listing_allowed(allowed, method: str, item: Any) -> bool:
    """The discovery side of the decision: may this caller see this approved item?"""
    if not isinstance(item, dict):
        return False
    if method == "resources/list":
        return resource_allowed(allowed, item.get("uri"))
    if method == "resources/templates/list":
        return template_allowed(allowed, item.get("uriTemplate"))
    if method == "prompts/list":
        return prompt_allowed(allowed, item.get("name"))
    return False


def matching_templates(lock: Any, uri: Any) -> List[str]:
    """Approved, observed, unquarantined templates that expand to ``uri``."""
    from interceptor.resource_policy import match_template
    from interceptor.schema_lock import TEMPLATE_KEY
    quarantined = getattr(lock, "quarantined", set()) or set()
    templates = getattr(lock, "template_locks", {}) or {}
    found = []
    for uri_template in sorted(getattr(lock, "verified_templates", ()) or ()):
        if TEMPLATE_KEY + uri_template in quarantined or uri_template not in templates:
            continue
        try:
            if match_template(uri_template, uri) is not None:
                found.append(uri_template)
        except ValueError:
            continue
    return found


def read_allowed(allowed, lock: Any, method: str, target: Any, via: Optional[str]) -> bool:
    """The use side of the decision, for a target the schema lock found readable.

    ``via``: "exact" or "template" (the schema lock's verdict reason)."""
    if method == "prompts/get":
        return prompt_allowed(allowed, target)
    if via == "template":
        return any(template_allowed(allowed, t) for t in matching_templates(lock, target))
    return resource_allowed(allowed, target)


def approved_kinds(lock: Any) -> List[str]:
    """The read-grant wildcards that cover what this workspace approved."""
    kinds = []
    if getattr(lock, "resource_locks", None):
        kinds.append(RESOURCE + ALL)
    if getattr(lock, "template_locks", None):
        kinds.append(TEMPLATE + ALL)
    if getattr(lock, "prompt_locks", None):
        kinds.append(PROMPT + ALL)
    return kinds


def migrate_roles(rows: Iterable[Tuple[str, str, Any]], lock: Any
                  ) -> Tuple[Dict[Tuple[str, str], list], List[Dict[str, Any]]]:
    """Make the pre-EG-10 implicit read reach explicit, exactly (no widening, no narrowing).

    ``rows``: (tenant, agent, entries). Before EG-10 a non-empty role could read every
    approved resource, template and prompt; such a role gets the wildcards for the kinds
    this workspace approved. Empty roles, ``"*"`` roles and roles that already carry any
    read grant are unchanged (they were either without reach, already total, or written
    for the new model). Returns ({(tenant, agent): new entries}, change records)."""
    wildcards = approved_kinds(lock)
    updates: Dict[Tuple[str, str], list] = {}
    changes: List[Dict[str, Any]] = []
    for tenant, agent, entries in rows:
        if not isinstance(entries, list) or not entries or not wildcards:
            continue
        if ALL in entries or any(reserved(entry) for entry in entries):
            continue
        after = list(entries) + [w for w in wildcards if w not in entries]
        updates[(tenant, agent)] = after
        changes.append({"tenant": tenant, "agent": agent, "before": list(entries), "after": after,
                        "added": [w for w in wildcards if w not in entries]})
    return updates, changes
