"""Phase 9: deny unsafe DNS answers before TCP, then pin and verify the peer."""
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest

from interceptor.adapter_security import OutboundPolicy
from interceptor.pinned_https import PinnedHTTPSContent, _PinnedConnection
from tests.test_phase08_ssrf_tool_output import service, tool_call
from tests.test_phase05_compatibility import auth_headers


@pytest.mark.parametrize('address',[
    '100.64.0.1','100.127.255.254','192.0.0.9','169.254.169.254','127.0.0.1',
    '10.0.0.1','0.0.0.0','224.0.0.1','::1','::','fe80::1','fec0::1','fd00:ec2::254',
    '::ffff:8.8.8.8','::ffff:127.0.0.1','64:ff9b::a9fe:a9fe',
    '64:ff9b:1::1','2002:7f00:1::','2001::1','2606:4700:4700::1111%eth0',
    '2001:20::1','2001:30::1','2001:1::1','2001:2::1','3fff::1','5f00::1',
])
def test_mixed_answer_rejects_special_use_and_translated_addresses(address):
    policy=OutboundPolicy(lambda host:['8.8.8.8',address])
    with pytest.raises(ValueError): policy.resolve('https://docs.example.test/')


def test_dual_stack_normalization_order_and_duplicates():
    answers=iter([
        ['8.8.8.8','2606:4700:4700:0:0:0:0:1111','8.8.8.8'],
        ['2606:4700:4700::1111','8.8.8.8'],
    ])
    policy=OutboundPolicy(lambda host:next(answers),allowed_hosts=['DOCS.example.test.'])
    lease=policy.resolve('https://docs.example.test./x')
    assert lease.hostname=='docs.example.test'
    assert policy.verify_connect(lease,'2606:4700:4700:0:0:0:0:1111')


@pytest.mark.parametrize('url',[
    'https://@docs.example.test/','https://docs.example.test:0/',
    'https://docs.example.test../','https://-docs.example.test/',
    'https://docs_example.test/','https://docs.example.test%00/',
])
def test_ambiguous_authorities_are_denied_without_resolution(url):
    calls=[]
    policy=OutboundPolicy(lambda host:calls.append(host) or ['8.8.8.8'])
    with pytest.raises(ValueError): policy.resolve(url)
    assert calls==[]


@pytest.mark.parametrize('next_answers',[
    ['127.0.0.1'], ['8.8.8.8','::1'], ['1.1.1.1'], [], ['100.64.0.1'],
])
def test_rebinding_denied_before_any_socket(monkeypatch,next_answers):
    answers=iter([['8.8.8.8'],next_answers]); sockets=[]
    policy=OutboundPolicy(lambda host:next(answers))
    lease=policy.resolve('https://docs.example.test/')
    monkeypatch.setattr('socket.create_connection',lambda *a,**k:sockets.append(a))
    with pytest.raises(ValueError,match='rebinding'):
        _PinnedConnection(lease,policy,1,None).connect()
    assert sockets==[]


@pytest.mark.parametrize('mutation',['expired','future','private','host','port','scheme'])
def test_expired_or_altered_lease_denied_before_socket(monkeypatch,mutation):
    now=[100.0]; sockets=[]
    policy=OutboundPolicy(lambda host:['8.8.8.8'],allowed_hosts=['docs.example.test'],clock=lambda:now[0])
    lease=policy.resolve('https://docs.example.test/')
    changes={'expired':{'issued_at':70.0},'future':{'issued_at':101.0},
             'private':{'addresses':('127.0.0.1',)},'host':{'hostname':'other.test'},
             'port':{'port':22},'scheme':{'scheme':'http'}}
    monkeypatch.setattr('socket.create_connection',lambda *a,**k:sockets.append(a))
    with pytest.raises(ValueError):
        _PinnedConnection(replace(lease,**changes[mutation]),policy,1,None).connect()
    assert sockets==[]


def test_dns_time_counts_toward_lease_expiry():
    now=[0.0]
    def resolver(host):
        now[0]+=31
        return ['8.8.8.8']
    with pytest.raises(ValueError,match='expired'):
        OutboundPolicy(resolver,clock=lambda:now[0]).resolve('https://docs.example.test/')


def test_peer_mismatch_closes_socket_before_tls(monkeypatch):
    closed=[]; tls=[]
    sock=SimpleNamespace(getpeername=lambda:('127.0.0.1',443),close=lambda:closed.append(True))
    monkeypatch.setattr('socket.create_connection',lambda *a,**k:sock)
    policy=OutboundPolicy(lambda host:['8.8.8.8'])
    connection=_PinnedConnection(policy.resolve('https://docs.example.test/'),policy,1,None)
    connection._context=SimpleNamespace(wrap_socket=lambda *a,**k:tls.append(k))
    with pytest.raises(ValueError,match='mismatch'): connection.connect()
    assert closed==[True] and tls==[] and connection.sock is None


def test_failed_numeric_connection_has_no_hostname_or_address_fallback(monkeypatch):
    calls=[]
    def unavailable(address,**kwargs):
        calls.append(address)
        raise OSError('unavailable')
    monkeypatch.setattr('socket.create_connection',unavailable)
    policy=OutboundPolicy(lambda host:['8.8.8.8','1.1.1.1'])
    with pytest.raises(OSError):
        _PinnedConnection(policy.resolve('https://docs.example.test/'),policy,1,None).connect()
    assert calls==[('1.1.1.1',443)]


@pytest.mark.asyncio
async def test_real_gateway_rebinding_denies_before_transport_and_upstream(build,monkeypatch):
    answers=iter([['8.8.8.8'],['127.0.0.1']]); sockets=[]
    transport=PinnedHTTPSContent(['docs.example.test'],resolver=lambda host:next(answers))
    app,_,upstream,priv=build(roles={'agent-1':['fetch_url']},safe_fetch=service(transport))
    monkeypatch.setattr('socket.create_connection',lambda *a,**k:sockets.append(a))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://gateway.test') as client:
        response=await client.post('/mcp',headers=auth_headers(priv),json=tool_call())
    assert response.json()['error']['code']==-32006
    assert not upstream.called and sockets==[]
