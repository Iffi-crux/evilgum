import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
import httpx
import pytest
from interceptor.approvals import ApprovalStore
from tests.test_runtime_security import runtime
from tests.conftest import make_token

ARGS={'workspace':'test','a':2,'b':3}
COORDS=dict(tenant='default',agent='agent-1',tool='calculate_math',action='calculate',
            resources={'workspace':'test'},arguments=ARGS)


@pytest.mark.parametrize('case',['pending','consumed','expired','revoked','emergency','foreign',
    'changed_args','changed_agent','changed_tool','changed_action','changed_resource'])
def test_durable_recovery_never_revives_or_extends(tmp_path,case):
    path=tmp_path/'approvals.db';now=[100]
    store=ApprovalStore(path,clock=lambda:now[0])
    grant=store.issue(**COORDS,approver='human',ttl_seconds=10)
    if case=='consumed':assert store.consume(grant['token'],**COORDS)[0]
    if case=='expired':now[0]=110
    if case=='revoked':store.revoke(grant['approval_id'])
    if case=='emergency':store.emergency_revoke('default','agent','agent-1')
    store=ApprovalStore(path,clock=lambda:now[0])
    coords=dict(COORDS)
    changes={'foreign':{'tenant':'other'},'changed_args':{'arguments':{**ARGS,'a':99}},
        'changed_agent':{'agent':'other'},'changed_tool':{'tool':'other'},
        'changed_action':{'action':'other'},'changed_resource':{'resources':{'workspace':'other'}}}
    coords.update(changes.get(case,{}))
    if case=='pending':
        recovered=store.recover(grant['approval_id'],**coords)
        assert recovered['expires_at']==grant['expires_at']==110
        assert recovered['token']!=grant['token']
        assert not store.consume(grant['token'],**coords)[0]
        assert store.consume(recovered['token'],**coords)[0]
        assert store.status(grant['approval_id'],'default')['status']=='consumed'
    else:
        with pytest.raises(ValueError):store.recover(grant['approval_id'],**coords)
    assert store.status(grant['approval_id'],'other') is None


def test_recovery_and_consumption_race(tmp_path):
    path=tmp_path/'a.db';store=ApprovalStore(path)
    for _ in range(12):
        grant=store.issue(**COORDS,approver='human')
        def recover():
            try:return ApprovalStore(path).recover(grant['approval_id'],**COORDS)
            except ValueError:return None
        def consume():return ApprovalStore(path).consume(grant['token'],**COORDS)[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            recovery=pool.submit(recover);consumption=pool.submit(consume)
            recovered,used=recovery.result(),consumption.result()
        assert bool(recovered)!=used
        if recovered:assert store.consume(recovered['token'],**COORDS)[0]
        assert store.status(grant['approval_id'],'default')['status']=='consumed'


def test_expiry_checked_after_write_lock(tmp_path):
    now=[100];store=ApprovalStore(tmp_path/'a.db',clock=lambda:now[0])
    grant=store.issue(**COORDS,approver='human',ttl_seconds=1)
    original=store._db
    def delayed_connection():
        now[0]=101
        return original()
    store._db=delayed_connection
    assert not store.consume(grant['token'],**COORDS)[0]


@pytest.mark.parametrize('ttl',[True,False,1.5,0,-1,3601])
def test_invalid_store_ttl(tmp_path,ttl):
    with pytest.raises(ValueError):ApprovalStore(tmp_path/'a.db').issue(**COORDS,approver='human',ttl_seconds=ttl)


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['valid','foreign','no_token','no_scope','audit_failure','storage_failure',
    'policy_changed','arguments_changed','consumed','expired','revoked','extra_field'])
async def test_operator_recovery_api(build,runtime,case):
    events=[]
    class Audit:
        def append(self,event):
            if case=='audit_failure':raise OSError('unavailable')
            events.append(event)
    app,deps,_,priv=build(audit=Audit());deps.runtime_security=runtime
    grant=runtime.approvals.issue(**COORDS,approver='human')
    if case=='consumed':runtime.approvals.consume(grant['token'],**COORDS)
    if case=='expired':runtime.approvals.clock=lambda:grant['expires_at']
    if case=='revoked':runtime.approvals.revoke(grant['approval_id'])
    if case=='policy_changed':runtime.policy.rules=[]
    if case=='storage_failure':runtime.approvals.path += '/missing.db'
    headers={'Authorization':'Bearer '+make_token(priv,scopes='' if case=='no_scope' else 'mcp.admin',
                tenant='other' if case=='foreign' else None)}
    if case=='no_token':headers={}
    body={'agent':'agent-1','tool':'calculate_math','arguments':dict(ARGS)}
    if case=='arguments_changed':body['arguments']['a']=99
    if case=='extra_field':body['ttl_seconds']=3600
    url='/admin/security/approvals/'+grant['approval_id']
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
        response=await client.post(url+'/recover',headers=headers,json=body)
        status=await client.get(url,headers=headers)
    if case=='valid':
        assert response.status_code==200 and status.status_code==200
        assert status.json()['status']=='pending'
        assert 'token' not in status.json() and 'arguments' not in status.json()
        assert response.headers['cache-control']=='no-store'
        assert not runtime.approvals.consume(grant['token'],**COORDS)[0]
        assert runtime.approvals.consume(response.json()['token'],**COORDS)[0]
        assert response.json()['token'] not in json.dumps(events)
    else:assert response.status_code in (400,401,403,409,503)
    if case=='foreign':assert status.status_code==404
    assert grant['token'] not in json.dumps(events)


@pytest.mark.asyncio
async def test_recovered_approval_through_gateway(build,runtime):
    effects=[]
    runtime.policy.bindings['calculate_math']['require_delegation']=False
    def provider(req):
        effects.append(1)
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})
    class Audit:
        def append(self,event):pass
    grant=runtime.approvals.issue(**COORDS,approver='human')
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream,audit=Audit())
        deps.runtime_security=runtime;deps.action_policy=runtime.policy
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            recovered=await client.post('/admin/security/approvals/'+grant['approval_id']+'/recover',
                headers={'Authorization':'Bearer '+make_token(priv,scopes='mcp.admin')},
                json={'agent':'agent-1','tool':'calculate_math','arguments':ARGS})
            assert recovered.status_code==200
            runtime.approvals=ApprovalStore(runtime.approvals.path)
            for token,expected in [(grant['token'],0),(recovered.json()['token'],1),(recovered.json()['token'],1)]:
                await client.post('/mcp',headers={'Authorization':'Bearer '+make_token(priv),
                    'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25',
                    'x-evilgum-approval':token},json={'jsonrpc':'2.0','id':1,'method':'tools/call',
                    'params':{'name':'calculate_math','arguments':ARGS}})
                assert len(effects)==expected
