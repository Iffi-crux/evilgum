"""
RBAC control plane (AG-11).

V5 problems this fixes:
  * Admin authority was `agent_id == "admin_agent"` (a guessable username). Admin
    is now a JWT scope proven by the IdP (see auth.require_admin) and lives
    nowhere in this file.
  * is_authorized() opened a fresh AsyncSession and hit SQLite on EVERY tool call,
    and once PER TOOL during tools/list (N round-trips). -> A single cached fetch
    of an agent's allowed-tool set, reused for the whole tools/list filter.
  * Still fail-closed: unknown agent -> no tools.

The role store is injected via an async loader so the engine is backend-agnostic
(SQLite today, Postgres for a horizontally-scalable fleet tomorrow) and testable
without a database.
"""
from __future__ import annotations

import time
import logging
from typing import Awaitable, Callable, Optional, Set

logger = logging.getLogger("gateway.rbac")

RoleLoader = Callable[[str, str], Awaitable[Optional[list]]]


class RbacEngine:
    """cache_ttl: seconds an agent's allowed-tool set may be served from memory
    (0 disables caching and stores nothing). Role writes through the admin API
    call invalidate(); writes made outside this process become visible within
    cache_ttl. The cache is bounded to cache_max_entries identities."""

    def __init__(self, loader: RoleLoader, cache_ttl: float = 30.0, *, cache_max_entries: int = 10_000):
        if cache_ttl < 0 or cache_max_entries < 1:
            raise ValueError("invalid RBAC cache settings")
        self._loader = loader
        self._ttl = cache_ttl
        self._max_entries = cache_max_entries
        self._cache: dict[tuple[str, str], tuple[float, frozenset]] = {}
        self._generation = 0

    async def allowed_tools(self, agent_id: str, *, tenant_id: str = "default") -> Set[str]:
        key = (tenant_id, agent_id)
        if self._ttl > 0:
            hit = self._cache.get(key)
            if hit and time.monotonic() - hit[0] < self._ttl:
                return set(hit[1])
        generation = self._generation
        raw = await self._loader(tenant_id, agent_id)
        allowed: Set[str] = set(raw) if raw else set()   # fail closed on missing role
        # Never cache when disabled, and never cache a read that raced an
        # invalidation (it may predate the role change).
        if self._ttl > 0 and generation == self._generation:
            self._store(key, frozenset(allowed))
        return allowed

    def _store(self, key, allowed: frozenset) -> None:
        now = time.monotonic()
        if key not in self._cache and len(self._cache) >= self._max_entries:
            for stale in [k for k, (t, _) in self._cache.items() if now - t >= self._ttl]:
                del self._cache[stale]
            if len(self._cache) >= self._max_entries:
                # Still full of live entries: drop the oldest.
                del self._cache[min(self._cache, key=lambda k: self._cache[k][0])]
        self._cache[key] = (now, allowed)

    async def is_authorized(self, agent_id: str, tool_name: str, *, tenant_id: str = "default") -> bool:
        allowed = await self.allowed_tools(agent_id, tenant_id=tenant_id)
        return "*" in allowed or tool_name in allowed

    def invalidate(self, agent_id: Optional[str] = None, *, tenant_id: str = "default") -> None:
        """Invalidate this process only; fleet-wide revocation is not implemented."""
        self._generation += 1
        if agent_id is None:
            self._cache.clear()
        else:
            self._cache.pop((tenant_id, agent_id), None)

    def invalidate_tenant(self, tenant_id: str) -> None:
        self._generation += 1
        for key in [k for k in self._cache if k[0] == tenant_id]:
            del self._cache[key]
