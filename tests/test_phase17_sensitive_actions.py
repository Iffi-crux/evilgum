import json
import httpx
import pytest
from interceptor.action_policy import ActionPolicyEngine, ActionPolicyError
from interceptor.approvals import ApprovalStore
from interceptor.sensitive_actions import classify_arguments, validate_sensitive_policy
from tests.test_runtime_security import runtime, credentials
from tests.conftest import make_token


@pytest.mark.parametrize('value', [None, {}, {'mode':'off','categories':['email']},
    {'mode':'block','categories':[]}, {'mode':'block','categories':['unknown']},
    {'mode':'approval','categories':['email','email']},
    {'mode':'block','categories':['email'],'extra':True}])
def test_invalid_policy_rejected(value):
    with pytest.raises(ValueError):
        validate_sensitive_policy(value)
    with pytest.raises(ActionPolicyError):
        ActionPolicyEngine({'enabled':True,'version':'17','bindings':{'x':{
            'static_action':'write','resources':{'r':'r'},'sensitive_data':value}},'rules':[]})


@pytest.mark.parametrize('args,expected', [
    ({'nested':[{'value':'person@example.test'}]}, ['email']),
    ({'person@example.test':'key'}, ['email']),
    ({'value':'１２３-４５-６７８９'}, ['us_ssn']),
    ({'value':'normal business text'}, []),
])
def test_nested_unicode_and_clean_values(args, expected):
    assert classify_arguments(args, {'mode':'block','categories':['email','us_ssn']}) == expected


def test_scan_bound_fails_closed():
    with pytest.raises(ValueError):
        classify_arguments({'x':'x'*65537}, {'mode':'block','categories':['email']})


@pytest.mark.asyncio
@pytest.mark.parametrize('case', ['block','approved','missing','changed','wrong_tenant',
    'wrong_agent','revoked','expired','restart','missing_runtime','audit_failure','timeout','clean'])
async def test_sensitive_action_gateway_boundary(build, runtime, case):
    effects, events = [], []
    binding = runtime.policy.bindings['calculate_math']
    binding['require_delegation'] = False
    binding['require_approval'] = False
    binding['sensitive_data'] = {'mode':'block' if case == 'block' else 'approval',
                               'categories':['email']}
    args = {'workspace':'test','a':2,'b':3,'note':'person@example.test'}
    if case == 'clean': args['note'] = 'ordinary text'
    coords = dict(tenant='default',agent='agent-1',tool='calculate_math',action='calculate',
                  resources={'workspace':'test'},arguments=args)
    if case == 'wrong_tenant': coords['tenant']='other'
    if case == 'wrong_agent': coords['agent']='other'
    approval = runtime.approvals.issue(**coords,approver='test-operator',ttl_seconds=60)
    if case == 'revoked': runtime.approvals.revoke(approval['approval_id'])
    if case == 'expired': runtime.approvals.clock=lambda: approval['expires_at']
    if case == 'restart': runtime.approvals=ApprovalStore(runtime.approvals.path)
    if case == 'changed': args['a']=99

    class Audit:
        def append(self,event):
            if case == 'audit_failure': raise OSError('audit unavailable')
            events.append(event)

    def provider(req):
        effects.append(json.loads(req.content))
        assert 'x-evilgum-approval' not in req.headers
        if case == 'timeout': raise httpx.ReadTimeout('uncertain effect')
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream,audit=Audit())
        deps.action_policy=runtime.policy
        deps.runtime_security=None if case=='missing_runtime' else runtime
        headers={'Authorization':'Bearer '+make_token(priv),
                 'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'}
        if case not in ('missing','clean'): headers['x-evilgum-approval']=approval['token']
        payload={'jsonrpc':'2.0','id':1,'method':'tools/call',
                 'params':{'name':'calculate_math','arguments':args}}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            response=await client.post('/mcp',headers=headers,json=payload)
            allowed=case in ('approved','restart','timeout','clean')
            assert len(effects)==int(allowed)
            if allowed and case != 'timeout': assert 'error' not in response.json()
            if not allowed: assert response.status_code>=400 or 'error' in response.json()
            if case in ('approved','restart','timeout'):
                await client.post('/mcp',headers=headers,json=payload)
                assert len(effects)==1
    assert 'person@example.test' not in json.dumps(events)
    assert approval['token'] not in json.dumps(events)
