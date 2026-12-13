import httpx
import pytest
from tests.conftest import make_token
from tests.test_runtime_security import runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["allow", "no_token", "no_scope", "foreign_tenant", "tenant_field", "invalid_args", "invalid_ttl", "audit_failure", "too_large"])
async def test_operator_approval_boundary(build, runtime, case):
    events=[]
    class Audit:
        def append(self,event):
            if case=="audit_failure": raise OSError("synthetic audit failure")
            events.append(event)
    app,deps,_,priv=build(audit=Audit())
    deps.runtime_security=runtime; deps.action_policy=runtime.policy
    headers={"Authorization":"Bearer "+make_token(priv,scopes="" if case=="no_scope" else "mcp.admin",tenant="other" if case=="foreign_tenant" else None)}
    if case=="no_token": headers={}
    arguments={"workspace":"test","a":2,"b":3}
    body=dict(agent="agent-1",tool="calculate_math",arguments=arguments)
    if case=="tenant_field": body["tenant"]="other"
    if case=="invalid_args": body["arguments"]={"workspace":"other"}
    if case=="invalid_ttl": body["ttl_seconds"]=True
    if case=="too_large": body["arguments"]={"large":"x"*40000}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://test") as client:
        response=await client.post("/admin/security/approvals",headers=headers,json=body)
    if case=="allow":
        assert response.status_code==200 and response.headers["cache-control"]=="no-store"
        token=response.json()["token"]
        assert runtime.approvals.consume(token,tenant="default",agent="agent-1",tool="calculate_math",action="calculate",resources={"workspace":"test"},arguments=arguments)[0]
        assert token not in str(events) and "arguments" not in str(events)
    else:
        assert response.status_code in {400,401,403,413,503}
        assert "token" not in response.json()


@pytest.mark.asyncio
async def test_containment_and_revoke_are_tenant_scoped(build,runtime):
    class Audit:
        def append(self,event): pass
    app,deps,_,priv=build(audit=Audit()); deps.runtime_security=runtime
    coords=dict(agent="a",tool="tool",action="write",resources={"r":"x"},arguments={})
    own=runtime.approvals.issue(tenant="default",**coords,approver="operator")
    foreign=runtime.approvals.issue(tenant="other",**coords,approver="operator")
    headers={"Authorization":"Bearer "+make_token(priv,scopes="mcp.admin")}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://test") as client:
        for approval in (own,foreign):
            assert (await client.post('/admin/security/approvals/'+approval['approval_id']+'/revoke',headers=headers,json={})).status_code==200
        assert not runtime.approvals.consume(own['token'],tenant="default",**coords)[0]
        assert runtime.approvals.consume(foreign['token'],tenant="other",**coords)[0]
        response=await client.post('/admin/security/containment',headers=headers,json={"kind":"tenant","value":"other"})
        assert response.status_code==200
        assert runtime.approvals.is_revoked("default","any","any")
        assert not runtime.approvals.is_revoked("other","any","any")
        page=await client.get('/operator')
        assert page.status_code==200 and '__NONCE__' not in page.text
        assert "frame-ancestors 'none'" in page.headers['content-security-policy']
        assert "localStorage" not in page.text


@pytest.mark.asyncio
async def test_operator_delegation_issue_and_tenant_scoped_revocation(build,runtime):
    class Audit:
        def append(self,event): pass
    app,deps,_,priv=build(audit=Audit()); deps.runtime_security=runtime
    headers={"Authorization":"Bearer "+make_token(priv,scopes="mcp.admin")}
    foreign=runtime.delegations.issue_root(tenant='other',subject='agent',capabilities=['read'],session_id='s')
    foreign_id=runtime.delegations.verify(foreign)['id']
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
        response=await client.post('/admin/security/delegations',headers=headers,json={'agent':'agent-1','session_id':'s','capabilities':['read']})
        assert response.status_code==200
        own=response.json()
        assert runtime.delegations.verify(own['token'])['session_id']=='s'
        for ident in (own['delegation_id'],foreign_id):
            assert (await client.post('/admin/security/delegations/'+ident+'/revoke',headers=headers,json={})).status_code==200
        with pytest.raises(ValueError,match='revoked'): runtime.delegations.verify(own['token'])
        assert runtime.delegations.verify(foreign)['tenant']=='other'


@pytest.mark.asyncio
@pytest.mark.parametrize("actor,status", [("alice@example.com", 200), ("", 200), ("bad\nactor", 401), ("x" * 257, 401)])
async def test_admin_audit_names_the_person_behind_a_portal_change(build, runtime, actor, status):
    # The hosted portal signs admin tokens as 'portal-admin'; eg_actor names the signed-in person.
    import jwt as _jwt, time as _time
    from tests.conftest import AUD, ISS
    events = []
    class Audit:
        def append(self, event): events.append(event)
    app, deps, _, priv = build(audit=Audit())
    deps.runtime_security = runtime; deps.action_policy = runtime.policy
    now = int(_time.time())
    claims = {"sub": "portal-admin", "scope": "mcp.admin", "sid": "s", "iat": now, "exp": now + 60,
              "aud": AUD, "iss": ISS, "jti": "j"}
    if actor:
        claims["eg_actor"] = actor
    headers = {"Authorization": "Bearer " + _jwt.encode(claims, priv, algorithm="RS256")}
    body = dict(agent="agent-1", tool="calculate_math", arguments={"workspace": "test", "a": 2, "b": 3})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/admin/security/approvals", headers=headers, json=body)
    assert response.status_code == status
    issued = [e for e in events if e.get("outcome") == "operator_issue_approval"]
    if status == 200:
        assert len(issued) == 1 and issued[0]["agent"] == "portal-admin"
        assert issued[0].get("actor", "") == actor
    else:
        assert not issued
