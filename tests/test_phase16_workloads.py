import copy
import json
import time
from types import SimpleNamespace
import httpx
import jwt
import pytest
from interceptor.auth import AuthError
from interceptor.action_policy import ActionPolicyEngine
from interceptor.workload_policy import WorkloadPolicy, WorkloadDenied, configured_workloads
from tests.conftest import make_token, ISS, AUD
from tests.test_phase05_compatibility import auth_headers, modern_request
from tests.test_phase12_output_provenance import Audit

ROLES = {'plan': ('read_file','read'), 'code': ('db_write','edit'),
         'test': ('calculate_math','test'), 'review': ('format_json','review')}


def document():
    return {'schema':1,'revision':1,'max_token_lifetime_seconds':900,'workloads':[
        {'tenant':'default','agent':role+'-agent','workload':role+'-job','role':role,'epoch':1,
         'grants':[{'tool':tool,'action':action,'resources':{'workspace':'project-a'}}]}
        for role,(tool,action) in ROLES.items()]}


def action_policy():
    # Deliberately broad existing RBAC/action rights: workload policy must narrow them.
    return ActionPolicyEngine({'enabled':True,'version':'workload-actions-v1',
        'bindings':{tool:{'static_action':action,'resources':{'workspace':'workspace'}} for tool,action in ROLES.values()},
        'rules':[{'effect':'allow','tenant':'*','agent':'*','tool':tool,'actions':[action],
                  'resources':[{'workspace':'*'}]} for tool,action in ROLES.values()]})


def principal(role='plan',**changes):
    now=int(time.time())
    values=dict(tenant_id='default',agent_id=role+'-agent',workload_id=role+'-job',
                workload_epoch=1,issued_at=now,expires_at=now+300,token_id='token',session_id='session')
    values.update(changes);return SimpleNamespace(**values)


def token(priv,actor='plan',**changes):
    now=int(time.time())
    claims=dict(sub=actor+'-agent',tenant='default',iat=now,exp=now+300,iss=ISS,aud=AUD,
                sid=actor+'-session',jti=actor+'-token',eg_workload=actor+'-job',eg_workload_epoch=1)
    claims.update(changes)
    return jwt.encode(claims,priv,algorithm='RS256')


def headers(priv,actor='plan',**changes):
    return {**auth_headers(priv),'Authorization':'Bearer '+token(priv,actor,**changes)}


def call(tool='read_file',workspace='project-a',**arguments):
    return modern_request('tools/call',name=tool,arguments={'workspace':workspace,**arguments})


def setup(build,tmp_path,upstream=None,doc=None,audit=None,**extras):
    audit=audit or Audit()
    guard=WorkloadPolicy(doc or document(),tmp_path/'workloads.db',audit)
    app,deps,up,priv=build(roles={role+'-agent':['*'] for role in ROLES},
        upstream=upstream,audit=audit,workloads=guard,action_policy=action_policy(),
        cfg_overrides={'audit_required':True},**extras)
    return app,deps,up,priv


@pytest.mark.asyncio
async def test_four_role_matrix_and_inventory_denials(build,tmp_path):
    from interceptor.inventory import InventoryStore
    effects=[]
    def provider(req):
        assert 'authorization' not in req.headers and 'x-workload-role' not in req.headers
        body=json.loads(req.content);effects.append(body['params']['name'])
        return httpx.Response(200,json={'jsonrpc':'2.0','id':body['id'],'result':{'content':[]}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        inventory=InventoryStore(tmp_path/'inventory.db')
        app,deps,_,priv=setup(build,tmp_path,upstream,inventory=inventory)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
            for role in ROLES:
                for target,(tool,_) in ROLES.items():
                    h=headers(priv,role,sid=role+'-'+target)
                    h['x-workload-role']=target
                    result=await client.post('/mcp',json=call(tool,role=target),headers=h)
                    assert result.status_code==200 and ('result' in result.json())==(target==role),result.text
    assert effects==[tool for tool,_ in ROLES.values()]
    rows=inventory.query('default','events')['items']
    assert len(rows)==16 and sum(x['status']=='REJECTED' for x in rows)==12


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['wrong_workload','wrong_epoch','unknown_subject','other_tenant','missing_claims',
    'long_lifetime','expired','forged','header_only','wrong_resource','policy_deny','role_claim_spoof'])
async def test_identity_and_grant_attacks_fail_before_provider(build,tmp_path,case):
    app,deps,up,priv=setup(build,tmp_path)
    # iat and exp come from the same instant: a lifetime of exactly 901 s, so a
    # second boundary crossed under load cannot turn it into an allowed 900 s.
    now=int(time.time())
    changes={'wrong_workload':{'eg_workload':'code-job'},'wrong_epoch':{'eg_workload_epoch':2},
        'unknown_subject':{'sub':'unknown'},'other_tenant':{'tenant':'other'},
        'long_lifetime':{'iat':now,'exp':now+901},'expired':{'exp':now-1},
        'role_claim_spoof':{'roles':['code','admin'],'role':'code'}}.get(case,{})
    h=headers(priv,**changes)
    if case in {'missing_claims','header_only'}:
        h['Authorization']='Bearer '+make_token(priv,sub='plan-agent')
        h['x-eg-workload']='plan-job';h['x-eg-workload-epoch']='1'
    if case=='forged':
        pieces=h['Authorization'].split('.')
        raw=jwt.utils.base64url_decode(pieces[1]);body=json.loads(raw);body['sub']='code-agent'
        pieces[1]=jwt.utils.base64url_encode(json.dumps(body).encode()).decode();h['Authorization']='.'.join(pieces)
    if case=='policy_deny':deps.action_policy.rules=[]
    request=call('db_write' if case=='role_claim_spoof' else 'read_file',
                 workspace='other' if case=='wrong_resource' else 'project-a')
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        response=await client.post('/mcp',headers=h,json=request)
    if case in {'wrong_resource','policy_deny','role_claim_spoof'}:
        assert response.status_code==200 and 'error' in response.json()
    else:assert response.status_code in {401,403}
    assert not up.called


@pytest.mark.parametrize('changes',[{'eg_workload_epoch':True},{'eg_workload_epoch':0},{'eg_workload_epoch':'1'},
    {'eg_workload':[]},{'eg_workload':''},{'jti':[]},{'sid':None},{'exp':float(int(time.time())+300)}])
def test_signed_malformed_claims_rejected(build,changes):
    _,deps,_,priv=build()
    with pytest.raises(AuthError):deps.verifier.verify(token(priv,**changes))


@pytest.mark.parametrize('mutation',['duplicate_subject','duplicate_workload','wildcard_tool','wildcard_resource',
    'empty_grants','duplicate_grant','extra_field','bad_revision','bad_epoch','long_ttl'])
def test_manifest_rejects_shared_or_ambiguous_identity(tmp_path,mutation):
    doc=document();item=doc['workloads'][0]
    if mutation=='duplicate_subject':doc['workloads'][1]['agent']=item['agent']
    if mutation=='duplicate_workload':doc['workloads'][1]['workload']=item['workload']
    if mutation=='wildcard_tool':item['grants'][0]['tool']='*'
    if mutation=='wildcard_resource':item['grants'][0]['resources']['workspace']='project-*'
    if mutation=='empty_grants':item['grants']=[]
    if mutation=='duplicate_grant':item['grants']*=2
    if mutation=='extra_field':item['permissions']='admin'
    if mutation=='bad_revision':doc['revision']=True
    if mutation=='bad_epoch':item['epoch']=True
    if mutation=='long_ttl':doc['max_token_lifetime_seconds']=3601
    with pytest.raises(ValueError):WorkloadPolicy(doc,tmp_path/'s.db',Audit())


def test_revision_restart_epoch_rotation_and_tombstones(tmp_path):
    path=tmp_path/'s.db';doc=document();first=WorkloadPolicy(doc,path,Audit())
    assert WorkloadPolicy(doc,path,Audit()).authenticate(principal())['role']=='plan'
    changed=copy.deepcopy(doc);changed['revision']=2;changed['workloads'][0]['role']='planner'
    with pytest.raises(ValueError,match='higher credential epoch'):WorkloadPolicy(changed,path,Audit())
    changed['workloads'][0]['epoch']=2;second=WorkloadPolicy(changed,path,Audit())
    with pytest.raises(RuntimeError):first.authenticate(principal())
    with pytest.raises(WorkloadDenied):second.authenticate(principal())
    assert second.authenticate(principal(workload_epoch=2))['role']=='planner'
    with pytest.raises(ValueError):WorkloadPolicy(doc,path,Audit())
    same_revision=copy.deepcopy(changed);same_revision['max_token_lifetime_seconds']=400
    with pytest.raises(ValueError):WorkloadPolicy(same_revision,path,Audit())
    removed=copy.deepcopy(changed);removed['revision']=3;removed['workloads']=removed['workloads'][1:]
    guard=WorkloadPolicy(removed,path,Audit())
    assert guard.registered(principal())
    with pytest.raises(WorkloadDenied):guard.authenticate(principal(workload_epoch=2))
    changed['revision']=4
    with pytest.raises(ValueError):WorkloadPolicy(changed,path,Audit())
    changed['workloads'][0]['epoch']=3
    assert WorkloadPolicy(changed,path,Audit()).authenticate(principal(workload_epoch=3))


def test_same_named_subjects_are_tenant_isolated(tmp_path):
    doc=document();foreign=copy.deepcopy(doc['workloads'][0]);foreign['tenant']='foreign'
    foreign['grants'][0]['resources']['workspace']='foreign-project';doc['workloads'].append(foreign)
    guard=WorkloadPolicy(doc,tmp_path/'s.db',Audit());policy=action_policy()
    for tenant,workspace in [('default','project-a'),('foreign','foreign-project')]:
        p=principal(tenant_id=tenant)
        guard.authorize(p,'read_file',policy.authorize(tenant,p.agent_id,'read_file',{'workspace':workspace}))
        with pytest.raises(WorkloadDenied):
            guard.authorize(p,'read_file',policy.authorize(tenant,p.agent_id,'read_file',{'workspace':'foreign-project' if tenant=='default' else 'project-a'}))


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['missing_table','missing_epoch','audit_identity','audit_action','audit_deny','drift','mode_drift'])
async def test_failure_paths_never_forward(build,tmp_path,case):
    audit=Audit();app,deps,up,priv=setup(build,tmp_path,audit=audit)
    if case=='missing_table':
        with deps.workloads.database() as db:db.execute('DROP TABLE workload_epochs')
    if case=='missing_epoch':
        with deps.workloads.database() as db:db.execute("DELETE FROM workload_epochs WHERE agent='plan-agent'")
    if case.startswith('audit_'):audit.fail_on={'audit_identity':'workload_identity','audit_action':'workload_action_authorized','audit_deny':'deny_workload'}[case]
    if case=='drift':deps.workloads.document['max_token_lifetime_seconds']=300
    if case=='mode_drift':app.state.cfg.enforcement_mode='off'
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        result=await client.post('/mcp',headers=headers(priv),json=call('db_write' if case=='audit_deny' else 'read_file'))
        assert result.status_code==503 and not up.called
        if case in {'missing_table','drift','mode_drift'}:assert (await client.get('/readyz')).status_code==503


@pytest.mark.asyncio
@pytest.mark.parametrize('change',['policy_update','offboard','expired'])
async def test_change_during_request_blocks_final_dispatch(build,tmp_path,change):
    from interceptor.identity_registry import IdentityRegistry
    registry=IdentityRegistry(tmp_path/'ids.db')
    app,deps,up,priv=setup(build,tmp_path,identity_registry=registry)
    original=deps.taint.evaluate_tool_call
    async def mutate(*args,**kwargs):
        allowed=await original(*args,**kwargs)
        if change=='policy_update':
            doc=document();doc['revision']=2;doc['workloads'][0]['epoch']=2
            WorkloadPolicy(doc,tmp_path/'workloads.db',Audit())
        elif change=='offboard':registry.offboard('default','plan-agent')
        else:deps.workloads.clock=lambda:time.time()+301
        return allowed
    deps.taint.evaluate_tool_call=mutate
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        response=await client.post('/mcp',headers=headers(priv),json=call())
    assert response.status_code in {403,503} and not up.called


@pytest.mark.asyncio
async def test_machines_cannot_be_operators_even_with_admin_scope(build,tmp_path):
    app,_,_,priv=setup(build,tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        for t in [token(priv,scope='mcp.admin'),make_token(priv,sub='plan-agent',scopes='mcp.admin')]:
            response=await client.get('/admin/security/inventory/events',headers={'Authorization':'Bearer '+t})
            assert response.status_code==403
        response=await client.get('/admin/security/inventory/events',headers={'Authorization':'Bearer '+make_token(priv,sub='human',scopes='mcp.admin')})
        assert response.status_code==503 and 'Inventory' in response.text  # Passed admin guard; profile absent.


def test_sticky_profile_partial_state_and_activation_audit(tmp_path):
    path=tmp_path/'s.db';config=tmp_path/'policy.json';config.write_text(json.dumps(document()))
    env={'WORKLOAD_POLICY_REQUIRED':'true','WORKLOAD_POLICY_PATH':str(config)}
    assert configured_workloads({},path,Audit()) is None
    guard=configured_workloads(env,path,Audit())
    with pytest.raises(ValueError):configured_workloads({},path,Audit())
    doc=document();doc['revision']=2;doc['workloads'][0]['epoch']=2
    with pytest.raises(OSError):WorkloadPolicy(doc,path,Audit('workload_policy_activation'))
    assert guard.authenticate(principal())
    with guard.database() as db:db.execute('DROP TABLE workload_epochs')
    with pytest.raises(RuntimeError):configured_workloads(env,path,Audit())


@pytest.mark.asyncio
async def test_delegation_and_approval_cannot_broaden_workload(build,tmp_path):
    from interceptor.approvals import ApprovalStore
    from interceptor.delegation import DelegationAuthority
    from interceptor.outcomes import OutcomeLedger
    from interceptor.runtime_security import RuntimeSecurity
    app,deps,up,priv=setup(build,tmp_path)
    policy=deps.action_policy;binding=policy.bindings['db_write']
    binding['require_delegation']=True;binding['require_approval']=True
    state=tmp_path/'runtime.db'
    runtime=RuntimeSecurity(policy,ApprovalStore(state),DelegationAuthority(b'x'*32,path=state),OutcomeLedger(state))
    deps.runtime_security=runtime
    arguments={'workspace':'project-a'}
    approval=runtime.approvals.issue(tenant='default',agent='plan-agent',tool='db_write',action='edit',
        resources=arguments,arguments=arguments,approver='operator')
    delegated=runtime.delegations.issue_root(tenant='default',subject='plan-agent',capabilities=['edit'],session_id='plan-session')
    h={**headers(priv),'x-evilgum-approval':approval['token'],'x-evilgum-delegation':delegated}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        assert 'error' in (await client.post('/mcp',headers=h,json=call('db_write'))).json()
    assert not up.called
    assert runtime.approvals.consume(approval['token'],tenant='default',agent='plan-agent',tool='db_write',
        action='edit',resources=arguments,arguments=arguments)[0]  # Denied before consuming authorization.


def test_actual_factory_and_signed_binding(monkeypatch,rsa_keys,tmp_path):
    from tests.test_v6_enterprise import _boot_env
    from interceptor.mode_policy import effective_digest
    config=tmp_path/'workloads.json';config.write_text(json.dumps(document()))
    policy=tmp_path/'action.json';engine=action_policy()
    policy.write_text(json.dumps({'enabled':True,'version':engine.version,'bindings':engine.bindings,'rules':engine.rules}))
    mod=_boot_env(monkeypatch,rsa_keys[1],EVILGUM_DATA_DIR=str(tmp_path/'data'),WORKLOAD_POLICY_REQUIRED='true',
        WORKLOAD_POLICY_PATH=str(config),ACTION_POLICY_PATH=str(policy))
    app=mod.build_production_app();deps=app.state.deps
    assert deps.workloads.tools(principal())=={'read_file'}
    before=effective_digest(app.state.cfg,deps);deps.workloads=None
    assert effective_digest(app.state.cfg,deps)!=before
    monkeypatch.setenv('WORKLOAD_POLICY_REQUIRED','false')
    with pytest.raises(ValueError,match='cannot be disabled'):mod.build_production_app()


@pytest.mark.asyncio
async def test_official_sdk_four_workloads_and_filtered_discovery(build,tmp_path):
    from datetime import timedelta
    from mcp import ClientSession
    from mcp.server.fastmcp import FastMCP
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared.exceptions import McpError
    from interceptor.schema_lock import compute_hash
    from tests.test_mcp_transport import serve
    backend=FastMCP('phase16-local-only',stateless_http=True,json_response=True);effects=[]
    @backend.tool()
    def read_file(workspace: str) -> str:
        """Read a synthetic plan."""
        effects.append(('read_file',workspace));return 'synthetic plan'
    @backend.tool()
    def db_write(workspace: str) -> str:
        """Record a synthetic edit."""
        effects.append(('db_write',workspace));return 'synthetic edit'
    @backend.tool()
    def calculate_math(workspace: str) -> str:
        """Run a synthetic test."""
        effects.append(('calculate_math',workspace));return 'synthetic test'
    @backend.tool()
    def format_json(workspace: str) -> str:
        """Review a synthetic result."""
        effects.append(('format_json',workspace));return 'synthetic review'
    pins={t.name:compute_hash(t.model_dump(by_alias=True,exclude_none=True)) for t in await backend.list_tools()}
    audit=Audit();guard=WorkloadPolicy(document(),tmp_path/'s.db',audit)
    async with serve(backend.streamable_http_app()) as provider:
        async with httpx.AsyncClient(timeout=5,trust_env=False) as upstream:
            app,_,_,priv=build(roles={r+'-agent':['*'] for r in ROLES},upstream=upstream,schema_locks=pins,
                audit=audit,workloads=guard,action_policy=action_policy(),
                cfg_overrides={'audit_required':True,'env':'staging','upstream_url':provider+'/mcp'})
            async with serve(app) as gateway:
                for role,(tool,_) in ROLES.items():
                    async with httpx.AsyncClient(headers={'Authorization':'Bearer '+token(priv,role)},timeout=5,trust_env=False) as client:
                        async with streamable_http_client(gateway+'/mcp',http_client=client) as (read,write,_):
                            async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=5)) as session:
                                await session.initialize()
                                assert [t.name for t in (await session.list_tools()).tools]==[tool]
                                assert not (await session.call_tool(tool,{'workspace':'project-a'})).isError
                                other=next(t for t,_ in ROLES.values() if t!=tool)
                                with pytest.raises((McpError,httpx.HTTPStatusError)):
                                    await session.call_tool(other,{'workspace':'project-a'})
                                assert [t.name for t in (await session.list_tools()).tools]==[tool]
    assert effects==[(tool,'project-a') for tool,_ in ROLES.values()]
    assert {e['role'] for e in audit.events if e['outcome']=='workload_action_authorized'}==set(ROLES)


@pytest.mark.asyncio
async def test_workloads_with_mandatory_adapter_proof_and_replay_denial(build,tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from interceptor.mediation import GatewayIntentSigner,GatewayIntentVerifier
    from interceptor.github_adapter import GitHubIssues,create_github_adapter,TOOLS
    from interceptor.provider_receipts import ProviderReceiptVerifier
    from interceptor.schema_lock import compute_hash
    from interceptor.config import Capability
    from interceptor.approvals import ApprovalStore
    from interceptor.delegation import DelegationAuthority
    from interceptor.outcomes import OutcomeLedger
    from interceptor.runtime_security import RuntimeSecurity
    from tests.test_github_adapter import FakeGitHub,credentials
    external=FakeGitHub();service=GitHubIssues(credentials(),['test/demo'],'2026-03-10',external)
    signing=Ed25519PrivateKey.generate();receipt=Ed25519PrivateKey.generate()
    signer=GatewayIntentSigner(signing,'gateway')
    verifier=GatewayIntentVerifier({'gateway':signing.public_key()},{'gateway':['default']})
    adapter=create_github_adapter(service,verifier,'local-provider',tmp_path/'adapter.db',
        receipt_key=receipt,receipt_key_id='adapter-key',mediation_policy_versions=['workload-github-v1'])
    tools={'plan':('github_list_issues','issues.list'),'code':('github_create_issue','issues.create')}
    doc=document();doc['workloads']=doc['workloads'][:2]
    for binding in doc['workloads']:
        tool,action=tools[binding['role']]
        binding['grants']=[{'tool':tool,'action':action,'resources':{'owner':'test','repo':'demo'}}]
    policy=ActionPolicyEngine({'enabled':True,'version':'workload-github-v1',
        'bindings':{t:{'static_action':a,'resources':{'owner':'owner','repo':'repo'}} for t,a in tools.values()},
        'rules':[{'effect':'allow','tenant':'default','agent':'*','tool':t,'actions':[a],
                 'resources':[{'owner':'test','repo':'demo'}]} for t,a in tools.values()]})
    runtime=RuntimeSecurity(policy,ApprovalStore(tmp_path/'runtime.db'),
        DelegationAuthority(b'x'*32,path=tmp_path/'runtime.db'),OutcomeLedger(tmp_path/'runtime.db'),
        attestor=signer,provider='local-provider',receipt_verifier=ProviderReceiptVerifier({('local-provider','adapter-key'):receipt.public_key()}))
    audit=Audit();guard=WorkloadPolicy(doc,tmp_path/'workloads.db',audit);markers=[]
    def capture(req):markers.append(req.headers.get('x-evilgum-attestation'))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter),event_hooks={'request':[async_capture(capture)]}) as upstream:
        app,deps,_,priv=build(roles={'plan-agent':['*'],'code-agent':['*']},upstream=upstream,audit=audit,
            workloads=guard,action_policy=policy,schema_locks={t['name']:compute_hash(t) for t in TOOLS},
            cfg_overrides={'audit_required':True,'upstream_url':'https://adapter.local/mcp',
                'capabilities':{'github_list_issues':{Capability.SOURCE},'github_create_issue':{Capability.STATE_WRITE}}})
        deps.runtime_security=runtime
        write={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'github_create_issue',
            'arguments':{'owner':'test','repo':'demo','title':'synthetic phase16 write'}}}
        def legacy(role):return {**headers(priv,role),'MCP-Protocol-Version':'2025-11-25'}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
            assert 'result' in (await client.post('/mcp',headers=legacy('code'),json={'jsonrpc':'2.0','id':2,'method':'tools/list'})).json()
            assert 'error' in (await client.post('/mcp',headers=legacy('plan'),json=write)).json()
            assert external.requests==[]
            response=await client.post('/mcp',headers=legacy('code'),json=write)
            assert 'result' in response.json(),response.text
            marker=markers[-1]
            intent=next(e['intent_id'] for e in audit.events if e['outcome']=='authorized_intent')
            assert runtime.outcomes.get(intent)['state']=='COMPLETED'
        assert len(external.requests)==1
        assert (await upstream.post('https://adapter.local/mcp',json=write)).status_code==400
        assert (await upstream.post('https://adapter.local/mcp',json=write,headers={'x-evilgum-attestation':marker})).status_code==400
        assert len(external.requests)==1
        assert external.requests[0][2]['headers']['Authorization']=='Bearer synthetic-write-token'
    adapter.state.coverage.close()


def async_capture(function):
    async def capture(request):function(request)
    return capture


def test_lifetime_change_requires_fresh_credentials_for_every_retained_workload(tmp_path):
    path=tmp_path/'s.db';doc=document();WorkloadPolicy(doc,path,Audit())
    doc['revision']=2;doc['max_token_lifetime_seconds']=1200
    with pytest.raises(ValueError,match='higher credential epoch'):WorkloadPolicy(doc,path,Audit())
    for item in doc['workloads']:item['epoch']+=1
    guard=WorkloadPolicy(doc,path,Audit())
    with pytest.raises(WorkloadDenied):guard.authenticate(principal())
    assert guard.authenticate(principal(workload_epoch=2))


def test_initial_audit_failure_is_atomic_and_retryable(tmp_path):
    path=tmp_path/'s.db'
    with pytest.raises(OSError):WorkloadPolicy(document(),path,Audit('workload_policy_activation'))
    assert WorkloadPolicy(document(),path,Audit()).authenticate(principal())


@pytest.mark.parametrize('unsafe',['shadow','no_audit','no_action'])
def test_profile_refuses_unsafe_gateway_startup(build,tmp_path,unsafe):
    audit=Audit();guard=WorkloadPolicy(document(),tmp_path/'s.db',audit)
    with pytest.raises(ValueError):
        build(workloads=guard,action_policy=None if unsafe=='no_action' else action_policy(),
              audit=None if unsafe=='no_audit' else audit,
              cfg_overrides={'audit_required':True,'enforcement_mode':'shadow' if unsafe=='shadow' else 'enforce'})


@pytest.mark.asyncio
async def test_legacy_batch_unknown_identity_and_signed_removal(build,tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from tests.test_phase13_mode_policy import activate
    app,deps,up,priv=setup(build,tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        assert (await client.post('/rpc',json=[call()],headers=headers(priv))).status_code==400
        assert (await client.post('/mcp',json=modern_request('server/discover'),headers=headers(priv,sub='unknown'))).status_code==403
        deps.mode_policy=activate(tmp_path,Ed25519PrivateKey.generate(),app.state.cfg,deps)
        deps.workloads=None
        assert (await client.post('/mcp',json=call(),headers=headers(priv))).status_code==503
        assert (await client.get('/readyz')).status_code==503
    assert not up.called
