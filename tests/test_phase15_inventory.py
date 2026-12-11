import asyncio
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
import httpx
import pytest
from interceptor.auth import Principal
from interceptor.action_policy import ActionPolicyEngine
from interceptor.inventory import InventoryStore, configured_inventory
from tests.conftest import make_token
from tests.test_phase05_compatibility import auth_headers, modern_request
from tests.test_phase12_output_provenance import Audit


def begin(store, tenant='default', agent='agent-1', tool='calculate_math'):
    return store.begin(Principal(agent, tenant_id=tenant, session_id='private-session'),
        method='tools/call', tool=tool, action='calculate', policy_version='v1',
        provider='https://private-provider.example/secret', mode='enforce')


def call(tool='calculate_math', **arguments):
    return modern_request('tools/call', name=tool, arguments=arguments)


def policy():
    return ActionPolicyEngine({'enabled': True, 'version': 'inventory-test',
        'bindings': {'calculate_math': {'static_action': 'calculate', 'resources': {'workspace': 'workspace'}}},
        'rules': [{'effect': 'allow', 'tenant': 'default', 'agent': 'agent-1', 'tool': 'calculate_math',
                   'actions': ['calculate'], 'resources': [{'workspace': 'test'}]}]})


def test_durable_tenant_inventory_and_payload_minimization(tmp_path):
    store=InventoryStore(tmp_path/'state.db')
    first=begin(store); store.dispatch(first); store.complete(first, dispatched=True, failed=False)
    foreign=begin(store, 'foreign', tool='secret-tool');store.complete(foreign, dispatched=False, failed=True)
    store=InventoryStore(tmp_path/'state.db')
    rows=store.query('default','events')['items']
    assert len(rows)==1 and rows[0]['status']=='RESPONSE_RETURNED'
    assert len(rows[0]['session_digest'])==len(rows[0]['provider_digest'])==64
    assert store.query('default','tools')['items'][0]['name']=='calculate_math'
    assert store.query('foreign','tools')['items'][0]['name']=='secret-tool'
    assert store.query('empty','events')['items']==[]
    data=(tmp_path/'state.db').read_bytes()
    assert b'private-session' not in data and b'https://private-provider' not in data
    assert store.query('default','events')['provider_completion_verified'] is False


def test_concurrent_monotonic_pages_and_per_tenant_capacity(tmp_path):
    store=InventoryStore(tmp_path/'state.db', max_events=40)
    with ThreadPoolExecutor(max_workers=8) as pool:
        events=list(pool.map(lambda i: begin(store,tool='tool-'+str(i)), range(40)))
    assert sorted(e[1] for e in events)==list(range(1,41))
    for view,field in [('events','seq'),('tools','first_seq')]:
        seen=[];cursor=0
        while cursor is not None:
            page=store.query('default',view,after_seq=cursor,limit=7)
            seen.extend(r[field] for r in page['items']);cursor=page['next_after_seq']
        assert seen==list(range(1,41))
    assert store.query('default','agents')['items'][0]['observations']==40
    with pytest.raises(RuntimeError,match='capacity'):begin(store)
    assert begin(store,'foreign')[1]==1


@pytest.mark.parametrize('dispatched,failed,status',[(False,False,'HANDLED_LOCALLY'),(False,True,'REJECTED'),
    (True,False,'RESPONSE_RETURNED'),(True,True,'UNKNOWN_OUTCOME')])
def test_state_transitions_are_not_provider_completion(tmp_path,dispatched,failed,status):
    store=InventoryStore(tmp_path/'s.db');event=begin(store)
    if dispatched:store.dispatch(event)
    store.complete(event,dispatched=dispatched,failed=failed)
    with pytest.raises(RuntimeError):store.dispatch(event)
    with pytest.raises(RuntimeError):store.complete(event,dispatched=dispatched,failed=failed)
    row=store.query('default','events')['items'][0]
    assert row['status']==status


@pytest.mark.parametrize('kwargs',[{'limit':0},{'limit':201},{'limit':True},{'after_seq':-1},
    {'after_seq':2**63},{'status':'SUCCESS'},{'agent':'a\nprivate'}])
def test_invalid_query_rejected(tmp_path,kwargs):
    with pytest.raises(ValueError):InventoryStore(tmp_path/'s.db').query('default','events',**kwargs)


def test_sticky_activation_partial_schema_and_missing_profile(tmp_path):
    path=tmp_path/'s.db'
    assert configured_inventory({},path) is None
    store=configured_inventory({'INVENTORY_REQUIRED':'true'},path)
    with pytest.raises(ValueError):configured_inventory({},path)
    with store.connect() as db:db.execute('DELETE FROM inventory_profile')
    with pytest.raises(RuntimeError):InventoryStore(path)
    with pytest.raises(RuntimeError):store.query('default','events')
    with store.connect() as db:db.execute('DROP TABLE inventory_events')
    with pytest.raises(RuntimeError):InventoryStore(path)


@pytest.mark.parametrize('env',[{'INVENTORY_REQUIRED':'TRUE'}, {'INVENTORY_REQUIRED':'true','INVENTORY_MAX_EVENTS_PER_TENANT':'0'},
    {'INVENTORY_REQUIRED':'true','INVENTORY_MAX_EVENTS_PER_TENANT':'1000001'},
    {'INVENTORY_REQUIRED':'true','INVENTORY_MAX_EVENTS_PER_TENANT':'nan'}])
def test_invalid_configuration(tmp_path,env):
    with pytest.raises(ValueError):configured_inventory(env,tmp_path/'s.db')


@pytest.mark.asyncio
async def test_actual_gateway_allowed_denied_and_policy_actions(build,tmp_path):
    store=InventoryStore(tmp_path/'s.db');effects=[]
    def provider(req):
        value=json.loads(req.content);effects.append(value)
        return httpx.Response(200,json={'jsonrpc':'2.0','id':value['id'],'result':{'content':[{'type':'text','text':'private-result-canary'}]}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},inventory=store,upstream=upstream,
            audit=Audit(),cfg_overrides={'audit_required':True})
        deps.action_policy=policy()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
            assert 'result' in (await client.post('/mcp',headers=auth_headers(priv),json=call(workspace='test',value='private-argument-canary'))).json()
            assert 'error' in (await client.post('/mcp',headers=auth_headers(priv),json=call('db_write',action='fake.action'))).json()
            assert 'error' in (await client.post('/mcp',headers=auth_headers(priv),json=call(workspace='other'))).json()
    rows=store.query('default','events')['items']
    assert [r['status'] for r in rows]==['RESPONSE_RETURNED','REJECTED','REJECTED']
    assert rows[0]['action']=='calculate' and rows[0]['policy_version']=='inventory-test'
    assert rows[1]['action'] is None and rows[2]['action'] is None
    assert store.query('default','actions')['items'][0]['observations']==1
    assert len(effects)==1
    raw=(tmp_path/'s.db').read_bytes()
    for canary in (b'private-result-canary',b'private-argument-canary',auth_headers(priv)['Authorization'].encode()):
        assert canary not in raw


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['healthy','no_token','no_scope','tenant_selector','duplicate','invalid_limit','bad_view',
    'bad_filter','audit_failure','missing_table'])
async def test_operator_inventory_boundary(build,tmp_path,case):
    store=InventoryStore(tmp_path/'s.db');begin(store);begin(store,'foreign',tool='foreign-only')
    audit=Audit('operator_read_inventory' if case=='audit_failure' else None)
    app,_,_,priv=build(inventory=store,audit=audit,cfg_overrides={'audit_required':True})
    headers={'Authorization':'Bearer '+make_token(priv,scopes='' if case=='no_scope' else 'mcp.admin')}
    if case=='no_token':headers={}
    suffix={'tenant_selector':'?tenant=foreign','duplicate':'?limit=1&limit=2','invalid_limit':'?limit=999',
            'bad_filter':'?status=BOGUS'}.get(case,'')
    if case=='missing_table':
        with store.connect() as db:db.execute('DROP TABLE inventory_entities')
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        response=await client.get('/admin/security/inventory/'+('bad' if case=='bad_view' else 'events')+suffix,headers=headers)
        if case=='healthy':
            assert response.status_code==200 and response.headers['cache-control']=='no-store'
            assert response.json()['tenant']=='default' and len(response.json()['items'])==1
            assert 'foreign-only' not in response.text
            other={'Authorization':'Bearer '+make_token(priv,scopes='mcp.admin',tenant='foreign')}
            assert 'foreign-only' in (await client.get('/admin/security/inventory/events',headers=other)).text
        else:
            assert response.status_code in {400,401,403,503} and 'items' not in response.json()


@pytest.mark.asyncio
@pytest.mark.parametrize('failure',['begin','dispatch','complete','audit_begin','audit_dispatch','audit_complete','provider_timeout','provider_error','tool_error','capacity'])
async def test_failure_boundaries_and_unknown_outcomes(build,tmp_path,monkeypatch,failure):
    store=InventoryStore(tmp_path/'s.db',max_events=1);effects=[]
    audit=Audit({'audit_begin':'inventory_observed','audit_dispatch':'inventory_dispatch','audit_complete':'inventory_response'}.get(failure))
    def broken(*args,**kwargs):raise OSError('synthetic storage failure')
    if failure in {'begin','dispatch','complete'}:monkeypatch.setattr(store,failure,broken)
    if failure=='capacity':begin(store)
    def provider(req):
        value=json.loads(req.content);effects.append(value)
        if failure=='provider_timeout':raise httpx.ReadTimeout('synthetic uncertain outcome')
        response={'jsonrpc':'2.0','id':value['id']}
        response.update({'error':{'code':-1,'message':'provider-error'}} if failure=='provider_error' else
            {'result':{'content':[],'isError':failure=='tool_error'}})
        return httpx.Response(200,json=response)
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,_,_,priv=build(roles={'agent-1':['calculate_math']},inventory=store,upstream=upstream,
            audit=audit,cfg_overrides={'audit_required':True})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
            response=await client.post('/mcp',json=call(),headers=auth_headers(priv))
    after=failure in {'complete','audit_complete','provider_timeout','provider_error','tool_error'}
    assert len(effects)==int(after)
    if failure not in {'provider_error','tool_error'}:assert response.status_code in {502,503}
    rows=store.query('default','events')['items']
    if failure=='begin':assert rows==[]
    elif failure in {'complete','audit_complete'}:assert rows[0]['status']=='DISPATCH_INTENT'
    elif after:assert rows[0]['status']=='UNKNOWN_OUTCOME'
    elif failure=='capacity':assert rows[0]['status']=='OBSERVED'
    else:assert rows[0]['status']=='REJECTED'


@pytest.mark.asyncio
async def test_active_dispatch_visible_and_restart_preserves_unknown_pending(build,tmp_path):
    store=InventoryStore(tmp_path/'s.db');entered=asyncio.Event();release=asyncio.Event()
    async def provider(req):
        entered.set();await release.wait()
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,_,_,priv=build(roles={'agent-1':['calculate_math']},inventory=store,upstream=upstream,audit=Audit(),cfg_overrides={'audit_required':True})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
            task=asyncio.create_task(client.post('/mcp',json=call(),headers=auth_headers(priv)))
            try:
                await asyncio.wait_for(entered.wait(),3)
                reopened=InventoryStore(tmp_path/'s.db')
                assert reopened.query('default','events')['items'][0]['status']=='DISPATCH_INTENT'
            finally:release.set();await task
    assert reopened.query('default','events')['items'][0]['status']=='RESPONSE_RETURNED'


@pytest.mark.asyncio
async def test_readiness_missing_state_and_batch_rejection(build,tmp_path):
    store=InventoryStore(tmp_path/'s.db')
    app,_,up,priv=build(inventory=store,audit=Audit(),cfg_overrides={'audit_required':True})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        assert (await client.get('/readyz')).status_code==200
        assert (await client.post('/rpc',json=[call()],headers=auth_headers(priv))).status_code==400
        assert not up.called and store.query('default','events')['items']==[]
        with store.connect() as db:db.execute('DROP TABLE inventory_events')
        assert (await client.get('/readyz')).status_code==503
        assert (await client.post('/mcp',json=call(),headers=auth_headers(priv))).status_code==503
        assert not up.called


def test_factory_wiring_and_signed_capacity(monkeypatch,rsa_keys,tmp_path):
    from tests.test_v6_enterprise import _boot_env
    from interceptor.mode_policy import effective_digest
    mod=_boot_env(monkeypatch,rsa_keys[1],EVILGUM_DATA_DIR=str(tmp_path/'data'),INVENTORY_REQUIRED='true',
        INVENTORY_MAX_EVENTS_PER_TENANT='75')
    app=mod.build_production_app();deps=app.state.deps
    assert deps.inventory.max_events==75
    before=effective_digest(app.state.cfg,deps)
    deps.inventory.max_events=76
    assert effective_digest(app.state.cfg,deps)!=before
    monkeypatch.setenv('INVENTORY_REQUIRED','false')
    with pytest.raises(ValueError,match='cannot be disabled'):mod.build_production_app()


@pytest.mark.parametrize('overrides',[{'audit_required':False},{'audit_required':True,'enforcement_mode':'off'}])
def test_required_profile_rejects_unsafe_gateway(build,tmp_path,overrides):
    with pytest.raises(ValueError):build(inventory=InventoryStore(tmp_path/'s.db'),audit=Audit(),cfg_overrides=overrides)


def test_filters_match_only_tenant_metadata(tmp_path):
    store=InventoryStore(tmp_path/'s.db')
    event=begin(store);store.complete(event,dispatched=False,failed=True)
    begin(store,tool='different');begin(store,'foreign')
    found=store.query('default','events',agent='agent-1',tool='calculate_math',action='calculate',status='REJECTED')
    assert [item['seq'] for item in found['items']]==[1]
    assert store.query('default','events',tool="' OR 1=1 --")['items']==[]
    with pytest.raises(ValueError):store.query('default','tools',tool='calculate_math')


@pytest.mark.asyncio
async def test_disabled_action_policy_does_not_invent_actions(build,tmp_path):
    store=InventoryStore(tmp_path/'s.db')
    app,deps,_,priv=build(roles={'agent-1':['calculate_math']},inventory=store,audit=Audit(),cfg_overrides={'audit_required':True})
    deps.action_policy=ActionPolicyEngine.disabled()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        # Legacy fake provider exercises disabled-policy compatibility independently of SDK transport.
        assert 'result' in (await client.post('/rpc',json=call(action='fake.action'),headers=auth_headers(priv))).json()
    assert store.query('default','actions')['items']==[]


@pytest.mark.asyncio
async def test_signed_inventory_profile_removal_blocks_dispatch(build,tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from tests.test_phase13_mode_policy import activate
    store=InventoryStore(tmp_path/'s.db')
    app,deps,up,priv=build(inventory=store,audit=Audit(),cfg_overrides={'audit_required':True,'env':'staging'})
    deps.mode_policy=activate(tmp_path,Ed25519PrivateKey.generate(),app.state.cfg,deps)
    deps.inventory=None
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway') as client:
        assert (await client.post('/mcp',json=call(),headers=auth_headers(priv))).status_code==503
        assert (await client.get('/readyz')).status_code==503
    assert not up.called


@pytest.mark.asyncio
async def test_official_sdk_real_http_records_allowed_and_blocked_calls(build,tmp_path):
    from datetime import timedelta
    from mcp import ClientSession
    from mcp.server.fastmcp import FastMCP
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared.exceptions import McpError
    from interceptor.output_provenance import OutputProvenance
    from interceptor.schema_lock import compute_hash
    from tests.test_mcp_transport import serve
    backend=FastMCP('phase15-local-only',stateless_http=True,json_response=True);effects=[]
    @backend.tool()
    def calculate_math() -> str:
        """Return untrusted local test data."""
        return 'private-result-canary'
    @backend.tool()
    def db_write(value: str) -> str:
        """Record a local synthetic effect."""
        effects.append(value);return 'stored'
    pins={t.name:compute_hash(t.model_dump(by_alias=True,exclude_none=True)) for t in await backend.list_tools()}
    store=InventoryStore(tmp_path/'s.db')
    async with serve(backend.streamable_http_app()) as provider:
        async with httpx.AsyncClient(timeout=5,trust_env=False) as upstream:
            app,_,_,priv=build(roles={'agent-1':['calculate_math','db_write']},upstream=upstream,schema_locks=pins,
                audit=Audit(),inventory=store,output_provenance=OutputProvenance(tmp_path/'output.db'),
                cfg_overrides={'upstream_url':provider+'/mcp','env':'staging','audit_required':True})
            async with serve(app) as gateway:
                async with httpx.AsyncClient(headers={'Authorization':'Bearer '+make_token(priv)},timeout=5,trust_env=False) as client:
                    async with streamable_http_client(gateway+'/mcp',http_client=client) as (read,write,_):
                        async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=5)) as session:
                            await session.initialize();await session.list_tools()
                            assert not (await session.call_tool('calculate_math',{})).isError
                            with pytest.raises(McpError):await session.call_tool('db_write',{'value':'private-argument-canary'})
                async with httpx.AsyncClient(timeout=5,trust_env=False) as client:
                    response=await client.get(gateway+'/admin/security/inventory/events',headers={
                        'Authorization':'Bearer '+make_token(priv,scopes='mcp.admin')})
                    assert response.status_code==200
                    calls=[r for r in response.json()['items'] if r['method']=='tools/call']
                    assert [r['status'] for r in calls]==['RESPONSE_RETURNED','REJECTED']
    assert effects==[]
    assert b'private-result-canary' not in (tmp_path/'s.db').read_bytes()
    assert b'private-argument-canary' not in (tmp_path/'s.db').read_bytes()
