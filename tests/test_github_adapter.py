import json
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from interceptor.github_adapter import GitHubCredentialSet,GitHubIssues,create_github_adapter,TOOLS
from interceptor.action_policy import ActionPolicyEngine
from interceptor.config import Capability
from interceptor.provider_receipts import ProviderReceiptVerifier
from interceptor.schema_lock import compute_hash
from tests.conftest import make_token
from tests.test_runtime_security import runtime


class FakeGitHub:
    def __init__(self): self.requests=[]
    def request(self,method,url,**kwargs):
        self.requests.append((method,url,kwargs))
        if method=='GET': return [{'number':1,'title':'test','state':'open'},{'number':2,'pull_request':{}}]
        return {'number':3,'title':kwargs['body']['title'],'state':'open','html_url':'https://github.example/issue/3'}


def credentials():
    return GitHubCredentialSet('synthetic-read-token','synthetic-write-token')


@pytest.mark.parametrize('args',[{'owner':'other','repo':'demo','title':'x'}, {'owner':'test','repo':'../demo','title':'x'},
    {'owner':'test','repo':'demo','title':'x','url':'http://127.0.0.1'}, {'owner':'test','repo':'demo','title':''}])
def test_repositories_and_arguments_fail_before_http(args):
    transport=FakeGitHub(); service=GitHubIssues(credentials(),['test/demo'],'2026-03-10',transport)
    with pytest.raises(ValueError): service.execute('github_create_issue',args)
    assert transport.requests==[]


def test_read_only_listing_filters_pull_requests():
    transport=FakeGitHub(); service=GitHubIssues(credentials(),['test/demo'],'2026-03-10',transport)
    result=service.execute('github_list_issues',{'owner':'test','repo':'demo'})
    assert [item['number'] for item in result]==[1]
    assert transport.requests[0][0]=='GET'
    assert transport.requests[0][2]['headers']['Authorization']=='Bearer synthetic-read-token'


def test_distinct_provider_credentials_are_selected_by_exact_action():
    transport=FakeGitHub(); service=GitHubIssues(credentials(),['test/demo'],'2026-03-10',transport)
    service.execute('github_list_issues',{'owner':'test','repo':'demo'})
    service.execute('github_create_issue',{'owner':'test','repo':'demo','title':'one'})
    assert [r[2]['headers']['Authorization'] for r in transport.requests] == [
        'Bearer synthetic-read-token', 'Bearer synthetic-write-token']


def test_shared_or_unscoped_provider_credential_is_rejected():
    with pytest.raises(ValueError,match='distinct'):
        GitHubCredentialSet('same-token','same-token')
    with pytest.raises(ValueError,match='Scoped'):
        GitHubIssues('broad-token',['test/demo'],'2026-03-10',FakeGitHub())


@pytest.mark.asyncio
@pytest.mark.parametrize('mandatory_mediation',[False,True])
async def test_gateway_to_adapter_to_provider_and_signed_receipt(build,runtime,tmp_path,mandatory_mediation):
    external=FakeGitHub(); service=GitHubIssues(credentials(),['test/demo'],'2026-03-10',external)
    key=Ed25519PrivateKey.generate()
    runtime.receipt_verifier=ProviderReceiptVerifier({('local-provider','adapter-key'):key.public_key()})
    attestor=runtime.attestor
    if mandatory_mediation:
        from interceptor.mediation import GatewayIntentSigner,GatewayIntentVerifier
        signing_key=Ed25519PrivateKey.generate()
        runtime.attestor=GatewayIntentSigner(signing_key,'gateway')
        attestor=GatewayIntentVerifier({'gateway':signing_key.public_key()},{'gateway':['default']})
    adapter=create_github_adapter(service,attestor,'local-provider',tmp_path/'coverage.db',receipt_key=key,receipt_key_id='adapter-key',
        mediation_policy_versions=['github-v1'] if mandatory_mediation else None)
    runtime.policy=ActionPolicyEngine({'enabled':True,'version':'github-v1',
        'bindings':{'github_create_issue':{'static_action':'issues.create','resources':{'owner':'owner','repo':'repo'},'require_approval':True,'require_delegation':True}},
        'rules':[{'effect':'allow','tenant':'default','agent':'agent-1','tool':'github_create_issue','actions':['issues.create'],'resources':[{'owner':'test','repo':'demo'}]}]})
    records=[]
    class Audit:
        def append(self,event): records.append(event)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter)) as upstream:
        app,deps,_,priv=build(upstream=upstream,audit=Audit(),roles={'agent-1':['github_create_issue']},
            schema_locks={t['name']:compute_hash(t) for t in TOOLS},
            cfg_overrides={'upstream_url':'https://adapter.local/mcp','capabilities':{'github_create_issue':{Capability.STATE_WRITE},'github_list_issues':{Capability.SOURCE}}})
        deps.action_policy=runtime.policy; deps.runtime_security=runtime
        args={'owner':'test','repo':'demo','title':'synthetic issue'}
        approval=runtime.approvals.issue(tenant='default',agent='agent-1',tool='github_create_issue',action='issues.create',resources={'owner':'test','repo':'demo'},arguments=args,approver='operator')
        delegated=runtime.delegations.issue_root(tenant='default',subject='agent-1',capabilities=['issues.create'],session_id='sess-1')
        headers={'Authorization':'Bearer '+make_token(priv),'MCP-Protocol-Version':'2025-11-25','Accept':'application/json, text/event-stream',
            'X-EvilGum-Approval':approval['token'],'X-EvilGum-Delegation':delegated}
        request=dict(jsonrpc='2.0',id=1,method='tools/call',params=dict(name='github_create_issue',arguments=args))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            listing=await client.post('/mcp',headers=headers,json=dict(jsonrpc='2.0',id=2,method='tools/list'))
            assert 'result' in listing.json()
            response=await client.post('/mcp',headers=headers,json=request)
            assert 'result' in response.json(),response.text
            assert len(external.requests)==1
            intent=next(r['intent_id'] for r in records if r['outcome']=='authorized_intent')
            assert runtime.outcomes.get(intent)['state']=='COMPLETED'
            assert 'error' in (await client.post('/mcp',headers=headers,json=request)).json()
            assert len(external.requests)==1
        # A direct call without gateway authorization must not reach GitHub.
        direct=await upstream.post('http://adapter/mcp',json=request)
        assert direct.status_code==400 and len(external.requests)==1
    adapter.state.coverage.close()
