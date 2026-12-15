import copy
from types import SimpleNamespace
import httpx
import pytest
from interceptor.action_policy import ActionPolicyEngine
from interceptor.engagement_scope import ScopedTestAdapter,FIELDS,validate_scope
from tests.test_phase11_mediation import authorities,boundary,PROVIDER
from tests.test_runtime_security import runtime
from tests.conftest import make_token

ARGS=dict(engagement_id='eng-1',address='192.0.2.10',port=443)

@pytest.fixture(autouse=True)
def clock(monkeypatch):
    now=[100]
    monkeypatch.setattr('interceptor.engagement_scope.time',SimpleNamespace(time=lambda:now[0]))
    return now

def policy(tenant='acme'):
    return ActionPolicyEngine({'enabled':True,'version':'v1','bindings':{'calculate_math':{
        'static_action':'test.connect','resources':{k:k for k in FIELDS},'require_approval':True,
        'engagement_scope':{'id':'eng-1','tenant':tenant,'starts_at':90,'expires_at':110,
                            'targets':[{'address':'192.0.2.10','port':443}]}}},'rules':[{
        'effect':'allow','tenant':'*','agent':'agent-1','tool':'calculate_math','actions':['test.connect'],
        'resources':[{k:'*' for k in FIELDS}]}]})

@pytest.mark.parametrize('change',[{'address':'192.0.2.11'},{'port':80},{'port':True},{'port':'443'},
    {'address':'example.test'},{'address':'192.0.2.0/24'},{'address':'::ffff:192.0.2.10'},
    {'address':'224.0.0.1'},{'address':'0.0.0.0'},{'address':'192.000.002.010'},
    {'engagement_id':'other'},{'url':'https://other.test'},{'command':'scan all'}])
def test_scope_narrows_wildcard_grants(change):
    assert not policy().authorize('acme','agent-1','calculate_math',{**ARGS,**change}).allowed

@pytest.mark.parametrize('change',[{'expires_at':90},{'starts_at':True},{'expires_at':10**12},
    {'tenant':'*'},{'targets':[]},{'extra':True}])
def test_invalid_scope_manifest(change):
    scope=policy().bindings['calculate_math']['engagement_scope']
    with pytest.raises(ValueError):validate_scope({**scope,**change})

@pytest.mark.parametrize('case',['valid','early','expired','tenant','modified','missing','replay',
    'expires_during_reservation','timeout'])
def test_signed_scoped_adapter(tmp_path,clock,case):
    signer,verifier=authorities();guard=boundary(tmp_path,verifier);effects=[]
    class Backend:
        def run_exact(self,**kw):
            effects.append(kw)
            if case=='timeout':raise TimeoutError('uncertain result')
            return {'accepted':True}
    adapter=ScopedTestAdapter(guard,policy(),Backend())
    resources={k:str(v) for k,v in ARGS.items()}
    proof=signer.issue(tenant='acme',agent='agent-1',tool='calculate_math',action='test.connect',
        resources=resources,arguments=ARGS,policy_version='v1',provider=PROVIDER)
    args=dict(ARGS)
    if case=='early':clock[0]=89
    if case=='expired':clock[0]=110
    if case=='tenant':adapter.policy.bindings['calculate_math']['engagement_scope']['tenant']='other'
    if case=='modified':args['port']=80
    if case=='missing':proof=''
    if case=='expires_during_reservation':
        original=guard.reserve
        def reserve(*a,**kw):
            result=original(*a,**kw);clock[0]=110;return result
        guard.reserve=reserve
    try:
        if case in ('valid','replay'):
            assert adapter.execute(proof,'calculate_math',args)=={'accepted':True}
            with pytest.raises(ValueError):adapter.execute(proof,'calculate_math',args)
        else:
            with pytest.raises((ValueError,TimeoutError)):adapter.execute(proof,'calculate_math',args)
        assert len(effects)==int(case in ('valid','replay','timeout'))
    finally:guard.ledger.close()

@pytest.mark.asyncio
@pytest.mark.parametrize('case',['allowed','expired','target','foreign','missing_runtime','missing_approval'])
async def test_scope_gateway_boundary(build,runtime,clock,case):
    runtime.policy=policy('default');effects=[]
    approval=runtime.approvals.issue(tenant='default',agent='agent-1',tool='calculate_math',action='test.connect',
        resources={k:str(v) for k,v in ARGS.items()},arguments=ARGS,approver='human')
    args=dict(ARGS)
    if case=='target':args['address']='192.0.2.11'
    if case=='expired':clock[0]=110
    if case=='foreign':runtime.policy.bindings['calculate_math']['engagement_scope']['tenant']='other'
    class Audit:
        def append(self,event):pass
    def provider(req):
        effects.append(1)
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream,audit=Audit())
        deps.action_policy=runtime.policy;deps.runtime_security=None if case=='missing_runtime' else runtime
        headers={'Authorization':'Bearer '+make_token(priv),'Accept':'application/json, text/event-stream',
                 'MCP-Protocol-Version':'2025-11-25'}
        if case!='missing_approval':headers['x-evilgum-approval']=approval['token']
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            response=await client.post('/mcp',headers=headers,json={'jsonrpc':'2.0','id':1,'method':'tools/call',
                'params':{'name':'calculate_math','arguments':args}})
        assert len(effects)==int(case=='allowed')
        assert ('error' not in response.json())==(case=='allowed')
