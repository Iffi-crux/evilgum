import base64
import copy
import json
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from interceptor.project_trust import load_project_config,configured_project_trust
from interceptor.supply_chain import canonical,digest

URL='https://adapter.example.test/mcp'
DOC={'workspace':'acme/repo','mcpServers':{'reviewed':{'type':'streamable-http','url':URL}}}

@pytest.fixture
def setup(tmp_path):
    key=Ed25519PrivateKey.generate()
    paths=[tmp_path/x for x in ('project.json','manifest.json','signature.txt','trust.json')]
    paths[3].write_text(json.dumps({'release':base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()}))
    def publish(doc=DOC,revision=1,forged=False,identity=None,raw=None):
        raw=raw if raw is not None else json.dumps(doc).encode()
        paths[0].write_bytes(raw)
        manifest={'server_id':identity or 'evilgum-project:'+digest(b'acme/repo'),'version':revision,
                  'artifact_sha256':digest(raw),'signer':'release'}
        paths[1].write_text(json.dumps(manifest))
        paths[2].write_text(base64.b64encode((Ed25519PrivateKey.generate() if forged else key).sign(canonical(manifest))).decode())
    def load(**kw):
        options=dict(workspace='acme/repo',server='reviewed',allowed_urls=[URL],upstream_url=URL,state_path=tmp_path/'state.db')
        options.update(kw);return load_project_config(*paths,**options)
    return publish,load,paths,tmp_path


@pytest.mark.parametrize('case',['command','args','env','headers','shell','install','transport','http','userinfo',
    'query','fragment','unapproved','workspace','extra_root','duplicate','oversize','forged','identity',
    'upstream','missing_server','allowlist','tampered'])
def test_untrusted_candidates_rejected_without_advancing_revision(setup,case):
    publish,load,paths,_=setup;publish();assert load()['revision']==1
    doc=copy.deepcopy(DOC);entry=doc['mcpServers']['reviewed'];options={};raw=None
    if case in ('command','args','env','headers','shell'):entry[case]='blocked'
    if case=='install':doc['postinstall']='node install.js'
    if case=='transport':entry['type']='stdio'
    if case in ('http','userinfo','query','fragment','unapproved'):
        entry['url']={'http':'http://adapter.example.test/mcp','userinfo':'https://user:pass@adapter.example.test/mcp',
            'query':URL+'?token=secret','fragment':URL+'#x','unapproved':'https://other.test/mcp'}[case]
    if case=='workspace':doc['workspace']='other/repo'
    if case=='extra_root':doc['scripts']={}
    if case=='duplicate':raw=b'{"workspace":"wrong","workspace":"acme/repo","mcpServers":{}}'
    if case=='oversize':raw=b' '*65537
    if case=='upstream':options['upstream_url']='https://other.test/mcp'
    if case=='missing_server':options['server']='missing'
    if case=='allowlist':options['allowed_urls']=[]
    publish(doc,2,forged=case=='forged',identity='other' if case=='identity' else None,raw=raw)
    if case=='tampered':paths[0].write_bytes(paths[0].read_bytes()+b' ')
    with pytest.raises(ValueError):load(**options)
    publish();assert load()['revision']==1


def test_durable_rollback_and_revision_substitution(setup):
    publish,load,_,_=setup
    publish(revision=2);assert load()['revision']==2
    publish(revision=1)
    with pytest.raises(ValueError,match='rollback'):load()
    publish(revision=2,raw=json.dumps(DOC,indent=2).encode())
    with pytest.raises(ValueError,match='equivocation'):load()
    publish(revision=3);assert load()['revision']==3


def test_application_configuration_gate(setup):
    publish,load,paths,tmp_path=setup;publish()
    names=('PROJECT_CONFIG_PATH','PROJECT_CONFIG_MANIFEST','PROJECT_CONFIG_SIGNATURE','PROJECT_CONFIG_TRUST')
    env=dict(zip(names,map(str,paths)))
    env.update(PROJECT_CONFIG_REQUIRED='true',PROJECT_CONFIG_WORKSPACE='acme/repo',PROJECT_CONFIG_SERVER='reviewed',
               PROJECT_CONFIG_ALLOWED_URLS=json.dumps([URL]))
    assert configured_project_trust(env,URL,tmp_path/'gate.db')['revision']==1
    assert configured_project_trust({},URL,tmp_path/'none.db') is None
    for name in env:
        broken=dict(env);broken.pop(name)
        with pytest.raises(ValueError):configured_project_trust(broken,URL,tmp_path/'gate.db')
    env['PROJECT_CONFIG_REQUIRED']='false'
    with pytest.raises(ValueError):configured_project_trust(env,URL,tmp_path/'gate.db')
