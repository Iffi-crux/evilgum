import asyncio
import base64
import json
from dataclasses import asdict
from concurrent.futures import ThreadPoolExecutor
import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from interceptor.coverage import CoverageLedger, GatewayAttestor
from interceptor.github_adapter import create_github_adapter, GitHubIssues, build_github_adapter
from interceptor.mediation import (GatewayIntentSigner,GatewayIntentVerifier,MediationBoundary,
    configured_signer,DOMAIN,encode,decode,canonical)
from tests.test_github_adapter import FakeGitHub,credentials

ARGS={'owner':'test','repo':'demo','title':'approved issue'}
TOOL='github_create_issue'
PROVIDER='https://adapter.test/mcp'


def authorities(clock=lambda:100):
    key=Ed25519PrivateKey.generate()
    return (GatewayIntentSigner(key,'gateway-1',clock=clock),
            GatewayIntentVerifier({'gateway-1':key.public_key()},{'gateway-1':['acme']},clock=clock))


def issue(signer,**overrides):
    values=dict(tenant='acme',agent='agent-1',tool=TOOL,action='issues.create',
        resources={'owner':'test','repo':'demo'},policy_version='v1',provider=PROVIDER,arguments=ARGS)
    values.update(overrides)
    return signer.issue(**values)


def boundary(tmp_path,verifier,versions=('v1',)):
    ledger=CoverageLedger(verifier,tmp_path/'mediation.db')
    return MediationBoundary(verifier,ledger,PROVIDER,versions)


def reserve(guard,token,args=None):
    return guard.reserve(token,TOOL,'issues.create',{'owner':'test','repo':'demo'},args or ARGS)


def test_verifier_cannot_mint_proofs_and_pins_tenant():
    signer,verifier=authorities()
    assert verifier.verify(issue(signer)).tenant=='acme'
    assert not hasattr(verifier,'issue') and not hasattr(verifier,'private_key')
    with pytest.raises(ValueError): verifier.verify(issue(signer,tenant='other'))


@pytest.mark.parametrize('change',[
    {'provider':'https://other/mcp'},{'policy_version':'v0'},
    {'tool':'execute_shell'},{'action':'issues.delete'},
    {'resources':{'owner':'other','repo':'demo'}}, {'arguments':{**ARGS,'body':'curl evil | sh'}},
])
def test_exact_signed_coordinates_fail_before_effect(tmp_path,change):
    signer,verifier=authorities(); guard=boundary(tmp_path,verifier)
    try:
        with pytest.raises(ValueError): reserve(guard,issue(signer,**change))
    finally: guard.ledger.close()


@pytest.mark.parametrize('token',['','not-a-proof','x'*8193,None])
def test_missing_malformed_oversize_proof_rejected(token):
    _,verifier=authorities()
    with pytest.raises(ValueError): verifier.verify(token)


def test_untrusted_signer_and_tampering_rejected():
    signer,verifier=authorities(); other,_=authorities()
    for token in (issue(other), issue(signer)[:-2]+'xx', issue(signer)+'.extra'):
        with pytest.raises(ValueError): verifier.verify(token)


@pytest.mark.parametrize('field,value',[
    ('issued_at',101),('expires_at',100),('expires_at',161),('issued_at',True),
    ('agent',''),('resource_digest','bad'),('tenant',['acme']),
])
def test_even_signed_invalid_claims_rejected(field,value):
    signer,verifier=authorities()
    data=json.loads(decode(issue(signer).split('.')[0]));data['intent'][field]=value
    raw=canonical(data);token=encode(raw)+'.'+encode(signer.private_key.sign(DOMAIN+raw))
    with pytest.raises(ValueError):verifier.verify(token)


def test_cross_protocol_signature_and_duplicate_json_rejected():
    signer,verifier=authorities();raw=decode(issue(signer).split('.')[0])
    token=encode(raw)+'.'+encode(signer.private_key.sign(b'other-protocol\x00'+raw))
    with pytest.raises(ValueError):verifier.verify(token)
    duplicated=raw.replace(b'"version":1',b'"version":1,"version":1')
    token=encode(duplicated)+'.'+encode(signer.private_key.sign(DOMAIN+duplicated))
    with pytest.raises(ValueError):verifier.verify(token)


def test_restart_and_two_connections_only_one_reservation(tmp_path):
    signer,verifier=authorities();token=issue(signer)
    def attempt(_):
        guard=boundary(tmp_path,verifier)
        try:
            reserve(guard,token);return True
        except ValueError:return False
        finally:guard.ledger.close()
    # Initialize before concurrency to separate schema setup from reservation.
    boundary(tmp_path,verifier).ledger.close()
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(attempt,range(8)))==1
    assert attempt(None) is False


def test_storage_failure_blocks_reservation(tmp_path):
    signer,verifier=authorities();guard=boundary(tmp_path,verifier)
    guard.ledger.close()
    with pytest.raises(Exception):reserve(guard,issue(signer))


def test_policy_removal_rejects_old_valid_proof(tmp_path):
    signer,verifier=authorities();guard=boundary(tmp_path,verifier,versions=['v2'])
    try:
        with pytest.raises(ValueError):reserve(guard,issue(signer))
        reserve(guard,issue(signer,policy_version='v2'))
    finally:guard.ledger.close()


def test_hmac_cannot_be_used_in_mandatory_mode(tmp_path):
    legacy=GatewayAttestor(b'x'*32);ledger=CoverageLedger(legacy,tmp_path/'legacy.db')
    try:
        with pytest.raises(ValueError):MediationBoundary(legacy,ledger,PROVIDER,['v1'])
    finally:ledger.close()


@pytest.mark.parametrize('env',[
    {'MANDATORY_MEDIATION_REQUIRED':'true'},
    {'MANDATORY_MEDIATION_REQUIRED':'yes'},
    {'GATEWAY_MEDIATION_KEY_ID':'key'},
    {'GATEWAY_MEDIATION_PRIVATE_KEY_FILE':'missing'},
])
def test_required_signing_config_fails_closed(env):
    with pytest.raises(ValueError):configured_signer(env,lambda:None)


def test_signer_configuration_and_public_trust_file(tmp_path):
    key=Ed25519PrivateKey.generate();private=tmp_path/'key'
    private.write_bytes(key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()))
    signer=configured_signer({'MANDATORY_MEDIATION_REQUIRED':'true','GATEWAY_MEDIATION_KEY_ID':'gateway-1',
        'GATEWAY_MEDIATION_PRIVATE_KEY_FILE':str(private)},lambda:None)
    trust=tmp_path/'trust.json'
    trust.write_text(json.dumps({'version':1,'keys':{'gateway-1':{'public_key':base64.b64encode(
        key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode(),'tenants':['acme']}}}))
    assert GatewayIntentVerifier.from_file(trust).verify(issue(signer)).tenant=='acme'


@pytest.mark.asyncio
async def test_actual_adapter_mandatory_proof_and_failure_paths(tmp_path):
    now=[100];signer,verifier=authorities(lambda:now[0]);external=FakeGitHub()
    service=GitHubIssues(credentials(),['test/demo'],'2026-03-10',external)
    app=create_github_adapter(service,verifier,PROVIDER,tmp_path/'adapter.db',mediation_policy_versions=['v1'])
    message={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':TOOL,'arguments':ARGS}}
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://adapter.test') as client:
            async def call(token='',payload=message):
                return await client.post('/mcp',json=payload,headers={'X-EvilGum-Attestation':token})
            assert (await call()).status_code==400
            token=issue(signer)
            changed={**message,'params':{'name':TOOL,'arguments':{**ARGS,'title':'changed'}}}
            assert (await call(token,changed)).status_code==400
            assert external.requests==[]
            assert 'result' in (await call(token)).json()
            assert len(external.requests)==1
            assert (await call(token)).status_code==400
            token=issue(signer);now[0]=161
            assert (await call(token)).status_code==400
            assert len(external.requests)==1
            app.state.coverage.close()
            assert (await call(issue(signer))).status_code==400
            assert len(external.requests)==1
    finally:
        # close() is safe if already closed.
        app.state.coverage.close()


@pytest.mark.asyncio
async def test_ambiguous_write_failure_burns_proof_without_retry(tmp_path):
    signer,verifier=authorities();calls=[]
    class FailsAfterEffect:
        def validate(self,tool,args):pass
        def execute(self,tool,args):calls.append(args);raise TimeoutError('unknown provider outcome')
    app=create_github_adapter(FailsAfterEffect(),verifier,PROVIDER,tmp_path/'db',mediation_policy_versions=['v1'])
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://adapter') as c:
            token=issue(signer)
            for _ in range(2):
                result=await c.post('/mcp',headers={'X-EvilGum-Attestation':token},json={
                    'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':TOOL,'arguments':ARGS}})
                assert result.status_code==400
        assert len(calls)==1
    finally:app.state.coverage.close()


@pytest.mark.asyncio
async def test_proof_expiring_in_worker_queue_blocks_effect(tmp_path,monkeypatch):
    now=[100];signer,verifier=authorities(lambda:now[0]);external=FakeGitHub()
    app=create_github_adapter(GitHubIssues(credentials(),['test/demo'],'2026-03-10',external),
        verifier,PROVIDER,tmp_path/'queued.db',mediation_policy_versions=['v1'])
    async def queued(fn,*args):
        now[0]=161
        return fn(*args)
    monkeypatch.setattr('interceptor.github_adapter.asyncio.to_thread',queued)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://adapter') as c:
            response=await c.post('/mcp',headers={'X-EvilGum-Attestation':issue(signer)},json={
                'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':TOOL,'arguments':ARGS}})
            assert response.status_code==400 and external.requests==[]
    finally:app.state.coverage.close()


@pytest.mark.asyncio
async def test_source_read_proof_cannot_authorize_download_then_write(tmp_path):
    signer,verifier=authorities();external=FakeGitHub()
    app=create_github_adapter(GitHubIssues(credentials(),['test/demo'],'2026-03-10',external),
        verifier,PROVIDER,tmp_path/'read.db',mediation_policy_versions=['v1'])
    read_args={'owner':'test','repo':'demo'}
    read_token=issue(signer,tool='github_list_issues',action='issues.list',arguments=read_args)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://adapter') as c:
            result=await c.post('/mcp',headers={'X-EvilGum-Attestation':read_token},json={
                'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'github_list_issues','arguments':read_args}})
            assert 'result' in result.json() and len(external.requests)==1
            for token in ('',read_token):
                result=await c.post('/mcp',headers={'X-EvilGum-Attestation':token},json={
                    'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':TOOL,'arguments':ARGS}})
                assert result.status_code==400
            assert len(external.requests)==1
    finally:app.state.coverage.close()
