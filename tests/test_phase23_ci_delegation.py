import copy
import time
from types import SimpleNamespace
import httpx
import pytest
from interceptor.action_policy import ActionPolicyEngine
from interceptor.delegation import DelegationAuthority
from interceptor.ci_adapter import ci_delegation_capability
from tests.test_phase22_ci_adapter import policy,TARGET
from tests.test_runtime_security import runtime
from tests.conftest import make_token


def configured():
    p=policy('default')
    p.bindings['calculate_math'].update(require_delegation=True,ci_delegation_max_ttl=60)
    return p


@pytest.mark.parametrize('ttl',[True,0,-1,301,1.5,'60'])
def test_invalid_ci_delegation_lifetime(ttl):
    p=configured();p.bindings['calculate_math']['ci_delegation_max_ttl']=ttl
    with pytest.raises(ValueError):ActionPolicyEngine({'enabled':True,'version':'v1','bindings':p.bindings,'rules':p.rules})


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['valid','missing','action_only','wrong_target','wrong_provider','wrong_tool',
    'wrong_action','long_ancestor','expired','parent_revoked','parent_offboarded','wrong_session',
    'wrong_tenant','restart','missing_approval','no_child_grant','future_ancestor'])
async def test_ci_delegation_gateway_boundary(build,runtime,case):
    runtime.policy=configured();effects=[];events=[]
    now=[int(time.time())];runtime.delegations.clock=lambda:now[0]
    action='pipeline.trigger';tool='calculate_math'
    target=dict(TARGET,project='other') if case=='wrong_target' else TARGET
    cap=ci_delegation_capability('other' if case=='wrong_provider' else runtime.provider,
        'other' if case=='wrong_tool' else tool,'pipeline.read' if case=='wrong_action' else action,target)
    caps=[action] if case=='action_only' else [action,cap]
    tenant='other' if case=='wrong_tenant' else 'default'
    if case=='future_ancestor':now[0]+=10
    root=runtime.delegations.issue_root(tenant=tenant,subject='parent',session_id='parent-session',
        capabilities=caps,ttl_seconds=120 if case=='long_ancestor' else 60)
    parent=SimpleNamespace(tenant_id=tenant,agent_id='parent',session_id='parent-session')
    child=runtime.delegations.exchange_for_principal(root,parent,subject='agent-1',
        session_id='other' if case=='wrong_session' else 'sess-1',capabilities=caps,ttl_seconds=20)
    if case=='future_ancestor':now[0]-=10
    if case=='expired':now[0]+=20
    if case=='parent_revoked':runtime.delegations.revoke(root)
    if case=='parent_offboarded':runtime.delegations.revoke_subject(tenant,'parent')
    if case=='restart':runtime.delegations=DelegationAuthority(b'x'*32,path=runtime.approvals.path,clock=lambda:now[0])
    approval=runtime.approvals.issue(tenant='default',agent='agent-1',tool=tool,action=action,
        resources=TARGET,arguments=TARGET,approver='human')
    if case=='no_child_grant':runtime.policy.rules=[]
    class Audit:
        def append(self,event):events.append(event)
    def provider(req):
        assert 'x-evilgum-delegation' not in req.headers
        effects.append(1)
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':[tool]},upstream=upstream,audit=Audit())
        deps.action_policy=runtime.policy;deps.runtime_security=runtime
        headers={'Authorization':'Bearer '+make_token(priv),'Accept':'application/json, text/event-stream',
                 'MCP-Protocol-Version':'2025-11-25'}
        if case!='missing':headers['x-evilgum-delegation']=child
        if case!='missing_approval':headers['x-evilgum-approval']=approval['token']
        payload={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':tool,'arguments':TARGET}}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            response=await client.post('/mcp',headers=headers,json=payload)
            allowed=case in ('valid','restart')
            assert len(effects)==int(allowed)
            assert ('error' not in response.json())==allowed
            if allowed:
                await client.post('/mcp',headers=headers,json=payload)
                assert len(effects)==1
    assert child not in str(events) and root not in str(events)


def test_ci_attenuation_cannot_expand_target_and_inherits_expiry(tmp_path):
    now=[100];authority=DelegationAuthority(b'x'*32,path=tmp_path/'d.db',clock=lambda:now[0])
    one=ci_delegation_capability('provider','tool','pipeline.trigger',TARGET)
    two=ci_delegation_capability('provider','tool','pipeline.trigger',{**TARGET,'project':'other'})
    root=authority.issue_root(tenant='t',subject='parent',session_id='p',capabilities=['pipeline.trigger',one],ttl_seconds=30)
    principal=SimpleNamespace(tenant_id='t',agent_id='parent',session_id='p')
    with pytest.raises(ValueError):authority.exchange_for_principal(root,principal,subject='child',session_id='c',capabilities=['pipeline.trigger',two])
    child=authority.exchange_for_principal(root,principal,subject='child',session_id='c',capabilities=['pipeline.trigger',one],ttl_seconds=60)
    assert authority.verify(child)['exp']==130
    impostor=SimpleNamespace(tenant_id='t',agent_id='other',session_id='p')
    with pytest.raises(ValueError):authority.exchange_for_principal(root,impostor,subject='child',session_id='c',capabilities=[one])
