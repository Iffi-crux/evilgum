import json
import time
from concurrent.futures import ThreadPoolExecutor
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from interceptor.provider_receipts import ProviderReceiptVerifier
from interceptor.outcomes import OutcomeLedger
from tests.conftest import make_token
from tests.test_runtime_security import runtime
from tests.test_provider_receipts import sign
from tests.test_runtime_security import credentials


def prepare(runtime):
    key = Ed25519PrivateKey.generate()
    runtime.receipt_verifier = ProviderReceiptVerifier({('local-provider','test-provider-key'):key.public_key()})
    coords = dict(provider='local-provider',tenant='default',agent='agent-1',tool='calculate_math',
                  action='calculate',resource_digest='resource',argument_digest='arguments',policy_version='v1')
    runtime.outcomes.intend('intent-18','default',json.dumps(coords))
    runtime.outcomes.apply('timeout-18','intent-18','UNKNOWN')
    now=int(time.time())
    payload=dict(coords,version=1,event_id='callback-event',intent_id='intent-18',state='COMPLETED',
                 issued_at=now,expires_at=now+60)
    return key,payload


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['valid','restart','no_token','no_scope','foreign_tenant','unknown_intent',
    'forged','expired','future','tenant','agent','tool','action','resource_digest','argument_digest',
    'policy_version','provider','intent_id','unknown_key','missing_trust','audit_failure',
    'storage_failure','oversize','extra_field','conflict','invalid_transition','lineage_failure'])
async def test_signed_callback_http_boundary(build,runtime,case):
    key,payload=prepare(runtime)
    events=[]
    class Audit:
        def append(self,event):
            if case=='audit_failure': raise OSError('unavailable')
            events.append(event)
    app,deps,_,priv=build(audit=Audit());deps.runtime_security=runtime
    if case in ('tenant','agent','tool','action','resource_digest','argument_digest','policy_version','provider','intent_id'):
        payload[case]='changed'
    if case=='expired': payload.update(issued_at=int(time.time())-60,expires_at=int(time.time()))
    if case=='future': payload.update(issued_at=int(time.time())+100,expires_at=int(time.time())+150)
    receipt=sign(Ed25519PrivateKey.generate() if case=='forged' else key,payload,
                 key_id='unknown' if case=='unknown_key' else 'test-provider-key')
    if case=='conflict':
        runtime.reconcile_receipt('intent-18',receipt)
        payload['state']='ROLLED_BACK';receipt=sign(key,payload)
    if case=='invalid_transition':runtime.outcomes.apply('rejected','intent-18','REJECTED')
    if case=='restart':runtime.outcomes=OutcomeLedger(runtime.outcomes.path)
    if case=='missing_trust':runtime.receipt_verifier=None
    if case=='storage_failure':runtime.outcomes.path += '/missing.db'
    if case=='lineage_failure':
        class BrokenGraph:
            def _events(self,*args):raise OSError('lineage unavailable after ledger commit')
        runtime.call_graph=BrokenGraph()
    headers={'Authorization':'Bearer '+make_token(priv,scopes='' if case=='no_scope' else 'mcp.admin',
              tenant='foreign' if case=='foreign_tenant' else None)}
    if case=='no_token':headers={}
    body={'intent_id':'unknown' if case=='unknown_intent' else 'intent-18','receipt':receipt}
    if case=='oversize':body['receipt']='x'*40000
    if case=='extra_field':body['tenant']='default'
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
        response=await client.post('/admin/security/callbacks/receipt',headers=headers,json=body)
        if case in ('valid','restart'):
            assert response.status_code==200 and response.json()['status']=='COMPLETED'
            assert response.headers['cache-control']=='no-store'
            runtime.outcomes=OutcomeLedger(runtime.outcomes.path)
            replay=await client.post('/admin/security/callbacks/receipt',headers=headers,json=body)
            assert replay.json()['status']=='DUPLICATE'
        else:
            assert response.status_code in (400,401,403,404,409,413,503)
        if case=='lineage_failure':
            assert response.status_code==503
            runtime.call_graph=None
            retry=await client.post('/admin/security/callbacks/receipt',headers=headers,json=body)
            assert retry.json()['status']=='DUPLICATE'
    if case!='storage_failure':
        expected='COMPLETED' if case in ('valid','restart','conflict','lineage_failure') else 'REJECTED' if case=='invalid_transition' else 'UNKNOWN'
        assert runtime.outcomes.get('intent-18')['state']==expected
    assert receipt not in json.dumps(events)


def test_concurrent_signed_callback_replay(runtime):
    key,payload=prepare(runtime);receipt=sign(key,payload)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results=list(pool.map(lambda _:runtime.reconcile_receipt('intent-18',receipt),range(8)))
    assert results.count('COMPLETED')==1
    assert results.count('DUPLICATE')==7


def test_callback_event_cannot_cross_intents(runtime):
    key,payload=prepare(runtime)
    runtime.reconcile_receipt('intent-18',sign(key,payload))
    runtime.outcomes.intend('second','default',runtime.outcomes.get('intent-18')['coordinates'])
    payload['intent_id']='second'
    with pytest.raises(ValueError):runtime.reconcile_receipt('second',sign(key,payload))
    assert runtime.outcomes.get('second')['state']=='INTENDED'


@pytest.mark.asyncio
async def test_gateway_timeout_then_callback_never_reexecutes_provider(build,runtime):
    from dataclasses import asdict
    key=Ed25519PrivateKey.generate()
    runtime.receipt_verifier=ProviderReceiptVerifier({('local-provider','test-provider-key'):key.public_key()})
    effects=[]
    def provider(request):
        intent=runtime.attestor.verify(request.headers['x-evilgum-attestation'])
        effects.append(intent)
        raise httpx.ReadTimeout('effect occurred but transport timed out')
    class Audit:
        def append(self,event):pass
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream,audit=Audit())
        deps.runtime_security=runtime;deps.action_policy=runtime.policy
        args={'workspace':'test','a':2,'b':3}
        headers={**credentials(runtime,args),'Authorization':'Bearer '+make_token(priv),
                 'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            await client.post('/mcp',headers=headers,json={'jsonrpc':'2.0','id':1,'method':'tools/call',
                'params':{'name':'calculate_math','arguments':args}})
            assert len(effects)==1
            intent=effects[0];assert runtime.outcomes.get(intent.intent_id)['state']=='UNKNOWN'
            now=int(time.time())
            receipt=sign(key,dict(asdict(intent),version=1,event_id='delayed',state='COMPLETED',
                                  issued_at=now,expires_at=now+60))
            callback_headers={'Authorization':'Bearer '+make_token(priv,scopes='mcp.admin')}
            for expected in ('COMPLETED','DUPLICATE'):
                response=await client.post('/admin/security/callbacks/receipt',headers=callback_headers,
                    json={'intent_id':intent.intent_id,'receipt':receipt})
                assert response.status_code==200 and response.json()['status']==expected
            assert len(effects)==1
