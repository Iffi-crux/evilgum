"""Invisible gateway: end users ("u.<role>.<hash>") get their role template's tools, no row per user."""
import asyncio

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from interceptor import admin
from interceptor.proxy import create_app
from interceptor.rbac import RbacEngine
from tests.conftest import make_token

CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
USER = "u.reader." + "a" * 32
OTHER_ROLE = "u.ghost." + "b" * 32


def test_role_template_fallback_and_invalidation(build, monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    sessions = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(admin, "AsyncSessionLocal", sessions)

    async def initialize():
        async with engine.begin() as conn:
            await conn.run_sync(admin.Base.metadata.create_all)
    asyncio.run(initialize())
    original, deps, upstream, priv = build()
    deps.admin_router = admin.router
    deps.rbac = RbacEngine(admin.sqlalchemy_role_loader, cache_ttl=3600)
    app = create_app(original.state.cfg, deps)

    def as_admin(tenant="acme"):
        return {"Authorization": "Bearer " + make_token(priv, tenant=tenant, scopes="mcp.admin")}

    def call(agent, tenant="acme"):
        token = make_token(priv, sub=agent, sid=agent, tenant=tenant, scopes="mcp.read")
        return client.post("/rpc", json=CALL, headers={"Authorization": "Bearer " + token}).json()

    try:
        with TestClient(app) as client:
            assert "error" in call(USER)  # no template yet: denied
            assert client.post("/admin/roles/role:reader", json=["read_file"], headers=as_admin()).status_code == 200
            assert "result" in call(USER)
            assert "error" in call(OTHER_ROLE)  # a role the owner never defined
            assert "error" in call(USER, tenant="globex")  # templates are per workspace
            assert "error" in call("u.reader.short")  # malformed ids never match a template
            # Changing the template applies to cached users at once (tenant-wide invalidation).
            assert client.post("/admin/roles/role:reader", json=[], headers=as_admin()).status_code == 200
            assert "error" in call(USER)
            # A user's own row, if one is ever written, takes precedence over the template.
            assert client.post("/admin/roles/" + USER, json=["read_file"], headers=as_admin()).status_code == 200
            assert "result" in call(USER)
    finally:
        asyncio.run(engine.dispose())
