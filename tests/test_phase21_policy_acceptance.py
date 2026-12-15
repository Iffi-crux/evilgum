import base64
import copy
import json
import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from interceptor.signed_policy import load_signed_policy
from interceptor.supply_chain import canonical,digest
from tests.conftest import make_token


def document():
    return {'enabled':True,'version':'rules-a','bindings':{'calculate_math':{
        'static_action':'calculate','resources':{'workspace':'workspace'}}},'rules':[{
        'effect':'allow','tenant':'default','agent':'agent-1','tool':'calculate_math',
        'actions':['calculate'],'resources':[{'workspace':'test'}]}],
        'acceptance_tests':[
            dict(id='allowed',tenant='default',agent='agent-1',tool='calculate_math',arguments={'workspace':'test'},allowed=True),
            dict(id='foreign',tenant='other',agent='agent-1',tool='calculate_math',arguments={'workspace':'test'},allowed=False)]}


@pytest.fixture
def release(tmp_path):
    key=Ed25519PrivateKey.generate()
    paths=[tmp_path/name for name in ('policy.json','manifest.json','sig.txt','trust.json')]
    paths[3].write_text(json.dumps({'release':base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()}))
    def publish(doc,revision=1,forged=False):
        paths[0].write_text(json.dumps(doc))
        manifest=dict(server_id='evilgum-action-policy',version=revision,
                      artifact_sha256=digest(paths[0].read_bytes()),signer='release')
        paths[1].write_text(json.dumps(manifest))
        paths[2].write_text(base64.b64encode((Ed25519PrivateKey.generate() if forged else key).sign(canonical(manifest))).decode())
    def load(required=True):return load_signed_policy(*paths,state_path=tmp_path/'state.db',acceptance_required=required)
    return publish,load,paths


@pytest.mark.parametrize('case',['missing','empty','one','too_many','duplicate','wrong_expected','no_deny',
    'invalid_bool','extra','invalid_arguments','bad_identity','forged','tampered'])
def test_failed_candidate_does_not_advance_checkpoint(release,case):
    publish,load,paths=release
    original=document();publish(original);assert load().acceptance_result['passed']==2
    candidate=copy.deepcopy(original)
    cases=candidate['acceptance_tests']
    if case=='missing':candidate.pop('acceptance_tests')
    if case=='empty':cases.clear()
    if case=='one':cases.pop()
    if case=='too_many':candidate['acceptance_tests']=cases*129
    if case=='duplicate':cases[1]['id']=cases[0]['id']
    if case=='wrong_expected':cases[0]['allowed']=False
    if case=='no_deny':cases[1]=dict(cases[0],id='second')
    if case=='invalid_bool':cases[0]['allowed']=1
    if case=='extra':cases[0]['script']='do something'
    if case=='invalid_arguments':cases[0]['arguments']=[]
    if case=='bad_identity':cases[0]['tenant']=''
    publish(candidate,2,forged=case=='forged')
    if case=='tampered':paths[0].write_text(json.dumps({**candidate,'version':'modified'}))
    with pytest.raises(ValueError):load()
    publish(original,1)
    assert load().version=='rules-a'


def test_signed_forward_rollback_and_revision_reuse(release):
    publish,load,_=release;original=document()
    publish(original,1);load()
    tightened=copy.deepcopy(original);tightened['version']='rules-b'
    tightened['rules'].append(dict(effect='deny',tenant='default',agent='agent-1',tool='calculate_math',
        actions=['calculate'],resources=[{'workspace':'forbidden'}]))
    publish(tightened,2);load()
    publish(original,1)
    with pytest.raises(ValueError,match='rollback'):load()
    publish(original,2)
    with pytest.raises(ValueError,match='equivocation'):load()
    publish(original,3)
    assert load().version=='rules-a'
    assert load().acceptance_result=={'passed':2,'allow':1,'deny':1}


def test_legacy_opt_in_and_present_cases_never_ignored(release):
    publish,load,_=release;doc=document();doc.pop('acceptance_tests')
    publish(doc);assert load(False).enabled
    with pytest.raises(ValueError):load(True)
    doc['acceptance_tests']=[];publish(doc,2)
    with pytest.raises(ValueError):load(False)


@pytest.mark.asyncio
async def test_accepted_signed_bytes_control_gateway_dispatch(build,release):
    publish,load,_=release;publish(document());policy=load();effects=[]
    def provider(req):
        effects.append(1)
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream)
        deps.action_policy=policy
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            for workspace,count in [('forbidden',0),('test',1)]:
                response=await client.post('/mcp',headers={'Authorization':'Bearer '+make_token(priv),
                    'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'},
                    json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{
                        'name':'calculate_math','arguments':{'workspace':workspace}}})
                assert len(effects)==count
                assert ('error' not in response.json())==(workspace=='test')
