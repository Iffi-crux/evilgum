import copy
import httpx
import pytest
from interceptor.action_policy import ActionPolicyEngine
from interceptor.ci_adapter import CIAdapter,FIELDS
from tests.test_phase11_mediation import authorities,boundary,PROVIDER
from tests.test_runtime_security import runtime
from tests.conftest import make_token

TARGET=dict(organization='acme',project='demo',pipeline='build',ref='main')

def policy(tenant='acme',action='pipeline.trigger'):
    return ActionPolicyEngine({'enabled':True,'version':'v1','bindings':{'calculate_math':{
        'static_action':action,'resources':{k:k for k in FIELDS},'require_approval':action=='pipeline.trigger',
        'ci_scope':{'action':action,'targets':[dict(TARGET)]}}},'rules':[{
        'effect':'allow','tenant':tenant,'agent':'agent-1','tool':'calculate_math',
        'actions':[action],'resources':[{k:'*' for k in FIELDS}]}]})

def token(signer,action='pipeline.trigger',**changes):
    data=dict(tenant='acme',agent='agent-1',tool='calculate_math',action=action,resources=TARGET,
              arguments=TARGET,policy_version='v1',provider=PROVIDER)
    data.update(changes);return signer.issue(**data)

@pytest.mark.parametrize('change',[{'project':'other'},{'organization':'other'},{'pipeline':'deploy'},
    {'ref':'release'},{'ref':'../main'},{'ref':'main;curl'},{'ref':'*'},
    {'url':'https://evil.test'},{'token':'secret'},{'command':'run'},{'parameters':{}},{'project':True}])
def test_exact_ci_scope_overrides_broad_grants(change):
    assert not policy().authorize('acme','agent-1','calculate_math',{**TARGET,**change}).allowed

@pytest.mark.parametrize('case',['read','trigger','missing','forged_agent','wrong_action','wrong_provider',
    'wrong_version','modified','restart','timeout'])
def test_adapter_replay_and_action_separation(tmp_path,case):
    signer,verifier=authorities();guard=boundary(tmp_path,verifier);effects=[]
    action='pipeline.read' if case=='read' else 'pipeline.trigger'
    class Backend:
        def read_pipeline(self,**kw):effects.append(('read',kw));return {'state':'ready'}
        def trigger_pipeline(self,**kw):
            effects.append(('trigger',kw))
            if case=='timeout':raise TimeoutError('uncertain provider effect')
            return {'state':'accepted'}
    adapter=CIAdapter(guard,policy(action=action),Backend())
    changes={'forged_agent':{'agent':'other'},'wrong_action':{'action':'pipeline.read'},
        'wrong_provider':{'provider':'other'},'wrong_version':{'policy_version':'v0'}}.get(case,{})
    proof=token(signer,**{'action':action,**changes});args=dict(TARGET)
    if case=='missing':proof=''
    if case=='modified':args['ref']='other'
    try:
        if case in ('read','trigger','restart'):
            adapter.execute(proof,'calculate_math',args)
            assert effects[0][0]==('read' if case=='read' else 'trigger')
            if case=='restart':
                guard.ledger.close();guard=boundary(tmp_path,verifier)
                adapter=CIAdapter(guard,policy(action=action),Backend())
            with pytest.raises(ValueError):adapter.execute(proof,'calculate_math',args)
        else:
            with pytest.raises((ValueError,TimeoutError)):adapter.execute(proof,'calculate_math',args)
            if case=='timeout':
                with pytest.raises(ValueError):adapter.execute(proof,'calculate_math',args)
        assert len(effects)==int(case in ('read','trigger','restart','timeout'))
    finally:guard.ledger.close()

@pytest.mark.asyncio
@pytest.mark.parametrize('case',['allow','project','missing_runtime','missing_approval','changed_approval'])
async def test_ci_gateway_approval_and_scope(build,runtime,case):
    runtime.policy=policy('default');effects=[]
    class Audit:
        def append(self,event):pass
    def provider(req):
        effects.append(1)
        assert 'x-evilgum-approval' not in req.headers
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})
    args=dict(TARGET)
    approved=dict(TARGET,ref='other') if case=='changed_approval' else TARGET
    approval=runtime.approvals.issue(tenant='default',agent='agent-1',tool='calculate_math',
        action='pipeline.trigger',resources=TARGET,arguments=approved,approver='human')
    if case=='project':args['project']='other'
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream,audit=Audit())
        deps.action_policy=runtime.policy;deps.runtime_security=None if case=='missing_runtime' else runtime
        headers={'Authorization':'Bearer '+make_token(priv),'Accept':'application/json, text/event-stream',
                 'MCP-Protocol-Version':'2025-11-25'}
        if case!='missing_approval':headers['x-evilgum-approval']=approval['token']
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            response=await client.post('/mcp',headers=headers,json={'jsonrpc':'2.0','id':1,'method':'tools/call',
                'params':{'name':'calculate_math','arguments':args}})
        assert len(effects)==int(case=='allow')
        assert ('error' not in response.json())==(case=='allow')
