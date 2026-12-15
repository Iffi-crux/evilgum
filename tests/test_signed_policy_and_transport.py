import base64
import json
import ssl
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from interceptor.signed_policy import load_signed_policy
from interceptor.supply_chain import canonical,digest
from interceptor.pinned_https import PinnedHTTPSJSON,_PinnedConnection
from interceptor.adapter_security import OutboundPolicy


def test_signed_policy_actual_bytes_rollback_and_tamper(tmp_path):
    key=Ed25519PrivateKey.generate()
    paths=[tmp_path/name for name in ('policy.json','manifest.json','signature.txt','trust.json')]
    paths[3].write_text(json.dumps({'release':base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()}))
    policy={'enabled':True,'version':'v2','bindings':{},'rules':[]}
    paths[0].write_text(json.dumps(policy))
    def publish(version,server='evilgum-action-policy'):
        manifest=dict(server_id=server,version=version,artifact_sha256=digest(paths[0].read_bytes()),signer='release')
        paths[1].write_text(json.dumps(manifest)); paths[2].write_text(base64.b64encode(key.sign(canonical(manifest))).decode())
    publish(2)
    assert load_signed_policy(*paths,state_path=tmp_path/'state.db').version=='v2'
    paths[0].write_text(json.dumps({**policy,'version':'tampered'}))
    with pytest.raises(ValueError,match='drift'): load_signed_policy(*paths,state_path=tmp_path/'state.db')
    publish(1)
    with pytest.raises(ValueError,match='rollback'): load_signed_policy(*paths,state_path=tmp_path/'state.db')
    publish(3,'another-policy')
    with pytest.raises(ValueError,match='identify'): load_signed_policy(*paths,state_path=tmp_path/'state.db')


def test_transport_connects_numeric_ip_but_preserves_tls_hostname(monkeypatch):
    seen=[]
    class Sock:
        def getpeername(self): return ('8.8.8.8',443)
        def close(self): pass
    class Context:
        def wrap_socket(self,sock,server_hostname): seen.append(server_hostname); return sock
    policy=OutboundPolicy(lambda host:['8.8.8.8'],allowed_hosts=['api.example.test'])
    lease=policy.resolve('https://api.example.test/resource')
    context=ssl.create_default_context()
    connection=_PinnedConnection(lease,policy,5,context)
    connection._context=Context()
    monkeypatch.setattr('interceptor.pinned_https.socket.create_connection',lambda address,timeout:(seen.append(address),Sock())[1])
    connection.connect(); connection.close()
    assert seen==[('8.8.8.8',443),'api.example.test']


def test_dns_rebinding_denied_before_tls_or_http(monkeypatch):
    answers=[['8.8.8.8'],['127.0.0.1']]
    policy=OutboundPolicy(lambda host:answers.pop(0),allowed_hosts=['api.example.test'])
    lease=policy.resolve('https://api.example.test')
    class Sock:
        def getpeername(self): return ('8.8.8.8',443)
        def close(self): pass
    monkeypatch.setattr('interceptor.pinned_https.socket.create_connection',lambda *a,**kw:Sock())
    connection=_PinnedConnection(lease,policy,5,ssl.create_default_context())
    with pytest.raises(ValueError,match='rebinding'): connection.connect()


def test_transport_refuses_disabled_tls_and_unapproved_host():
    with pytest.raises(ValueError,match='Verified TLS'):
        PinnedHTTPSJSON(['example.test'],context=ssl._create_unverified_context())
    client=PinnedHTTPSJSON(['example.test'],resolver=lambda host:['8.8.8.8'])
    with pytest.raises(ValueError,match='allowlisted'): client.request('GET','https://other.test')
    with pytest.raises(ValueError,match='headers'): client.request('GET','https://example.test',headers={'Host':'other.test'})


@pytest.mark.parametrize('case',['ok','redirect','oversized','compressed','wrong_type'])
def test_transport_bounds_and_no_redirect_following(monkeypatch,case):
    requests=[]
    class Response:
        status=302 if case=='redirect' else 200
        def getheader(self,name,default=''):
            return {'Content-Encoding':'gzip' if case=='compressed' else 'identity',
                    'Content-Type':'text/html' if case=='wrong_type' else 'application/json'}.get(name,default)
        def read(self,size): return b'x'*size if case=='oversized' else b'{"ok":true}'
    class Connection:
        sock=None
        def __init__(self,*args): pass
        def connect(self): pass
        def request(self,*args,**kwargs): requests.append((args,kwargs))
        def getresponse(self): return Response()
        def close(self): pass
    monkeypatch.setattr('interceptor.pinned_https._PinnedConnection',Connection)
    client=PinnedHTTPSJSON(['example.test'],resolver=lambda host:['8.8.8.8'],max_bytes=64)
    if case=='ok': assert client.request('GET','https://example.test/path')=={'ok':True}
    else:
        with pytest.raises(ValueError): client.request('GET','https://example.test/path')
    assert len(requests)==1
