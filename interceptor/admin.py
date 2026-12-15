"""
Admin control plane + role store.

Backend-agnostic role loader for RbacEngine (SQLite now, Postgres-ready). The
admin router is mounted behind a scope check (auth.require_admin) in proxy.py, so
authority is a proven IdP scope, never a username. Role mutations invalidate the
RBAC cache in the current process. Deploy one worker for immediate revocation.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy import Column, String, JSON

_default_db = str(Path(os.environ.get("EVILGUM_DATA_DIR", "data")).resolve() / "admin.db").replace("\\", "/")
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///" + _default_db)
engine = create_async_engine(DATABASE_URL, echo=False)
AsyncSessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
Base = declarative_base()


class RoleModel(Base):
    # Deliberately do not inherit unscoped grants from the legacy roles table.
    __tablename__ = "tenant_roles"
    tenant_id = Column(String, primary_key=True)
    agent_id = Column(String, primary_key=True, index=True)
    allowed_tools = Column(JSON, nullable=False)


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def migrate_read_grants(lock, record_path, audit=None, *, session_factory=None) -> dict:
    """EG-10, once per data volume: make the pre-EG-10 implicit read reach explicit.

    Before EG-10 any non-empty role could read every approved resource, template
    and prompt. Each such role gets the matching wildcard grants, exactly what it
    could already reach (no widening, no narrowing). The change list is written to
    ``record_path`` (fsynced) and summarised in the audit before the roles change;
    with the record present the migration never runs again, so roles written later
    for the new model are never widened."""
    import json
    from sqlalchemy import select
    from interceptor import grants
    record_path = Path(record_path)
    if record_path.exists():
        return {"changed": 0, "already": True}
    factory = session_factory or AsyncSessionLocal
    async with factory() as session:
        rows = (await session.execute(select(RoleModel))).scalars().all()
        updates, changes = grants.migrate_roles(
            [(row.tenant_id, row.agent_id, list(row.allowed_tools or [])) for row in rows], lock)
        record = {"version": grants.MIGRATION_VERSION, "changes": changes}
        temporary = record_path.with_suffix(".tmp")
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(record, handle, sort_keys=True, indent=1)
            handle.flush(); os.fsync(handle.fileno())
        if audit is not None:
            audit.append({"outcome": "role_read_grants_migrated", "version": grants.MIGRATION_VERSION,
                          "changed": len(changes), "roles": [[c["tenant"], c["agent"]] for c in changes][:1000]})
        for row in rows:
            after = updates.get((row.tenant_id, row.agent_id))
            if after is not None:
                row.allowed_tools = after
        await session.commit()
        os.replace(temporary, record_path)   # the marker exists only once every role is written
    return {"changed": len(changes)}


# End users of a public (invisible) gateway: "u.<role>.<32 hex>", one agent per
# signed-in user. They have no row of their own; the portal writes one row per
# role ("role:<role>") and every user of that role gets its tools.
PUBLIC_USER = re.compile(r"u\.([a-z][a-z0-9-]{0,23})\.[0-9a-f]{32}")


async def sqlalchemy_role_loader(tenant_id: str, agent_id: str) -> Optional[list]:
    async with AsyncSessionLocal() as session:
        role = await session.get(RoleModel, (tenant_id, agent_id))
        if role is None:
            match = PUBLIC_USER.fullmatch(agent_id)
            if match:
                role = await session.get(RoleModel, (tenant_id, "role:" + match.group(1)))
        return role.allowed_tools if role else None


router = APIRouter(prefix="/admin", tags=["admin"])


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


@router.post("/roles/{agent_id}")
async def update_role(agent_id: str, allowed_tools: list[str], request: Request,
                      db: AsyncSession = Depends(get_db)):
    tenant_id = request.state.principal.tenant_id
    role = await db.get(RoleModel, (tenant_id, agent_id))
    if role:
        role.allowed_tools = allowed_tools
    else:
        db.add(RoleModel(tenant_id=tenant_id, agent_id=agent_id, allowed_tools=allowed_tools))
    await db.commit()
    # Invalidate the RBAC cache so the change is visible immediately.
    rbac = getattr(request.app.state, "rbac", None)
    if rbac is not None:
        if agent_id.startswith("role:"):
            rbac.invalidate_tenant(tenant_id)  # every user cached under this role template
        else:
            rbac.invalidate(agent_id, tenant_id=tenant_id)
    return {"status": "ok", "agent_id": agent_id, "allowed_tools": allowed_tools}


@router.get("/roles/{agent_id}")
async def get_role(agent_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    role = await db.get(RoleModel, (request.state.principal.tenant_id, agent_id))
    return {"allowed_tools": role.allowed_tools if role else []}
