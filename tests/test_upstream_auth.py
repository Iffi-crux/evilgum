import os
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from interceptor.upstream_auth import FixedEndpointBearer,FixedEndpointTransport,load_bearer_file


def test_loads_private_root_or_current_user_token_file(tmp_path):
    path=tmp_path/'token';path.write_text('synthetic-token\n');path.chmod(0o640)
    assert load_bearer_file(path)=='synthetic-token'


@pytest.mark.parametrize('content,mode',[(b'secret\nheader',0o600),(b'secret',0o644),
                                        (b'secret',0o660),(b'',0o600),(b'a'*4097,0o600)])
def test_rejects_unsafe_token_material(tmp_path,content,mode):
    path=tmp_path/'token';path.write_bytes(content);path.chmod(mode)
    with pytest.raises(ValueError):load_bearer_file(path)


def test_refuses_symlinks_and_nonabsolute_paths(tmp_path):
    token=tmp_path/'token';token.write_text('synthetic');token.chmod(0o600)
    link=tmp_path/'link';link.symlink_to(token)
    with pytest.raises((OSError,ValueError)):load_bearer_file(link)
    with pytest.raises(ValueError):load_bearer_file('relative-token')


@pytest.mark.asyncio
async def test_bearer_is_sent_only_to_the_exact_endpoint_and_redirects_stop():
    seen=[];endpoint='https://mcp.example.com/mcp';token='synthetic-private-token'
    def handler(request):
        seen.append(request)
        return httpx.Response(302,headers={'location':'https://other.example/mcp'})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler),
            auth=FixedEndpointBearer(endpoint,token),follow_redirects=False,trust_env=False) as client:
        response=await client.post(endpoint,json={'jsonrpc':'2.0'})
        assert response.status_code==302 and len(seen)==1
        assert seen[0].headers['authorization']=='Bearer '+token
        for wrong in ('https://other.example/mcp','https://mcp.example.com/other',
                      'https://mcp.example.com/mcp?next=secret','http://mcp.example.com/mcp'):
            with pytest.raises(ValueError):await client.post(wrong,json={})
        with pytest.raises(ValueError):await client.post(endpoint,headers={'Authorization':'Bearer other'})
    assert len(seen)==1


@pytest.mark.asyncio
async def test_gateway_mcp_transport_uses_upstream_key_without_returning_it():
    from interceptor.mcp_transport import forward_json
    endpoint='https://mcp.example.com/mcp';token='synthetic-upstream-private-key';seen=[]
    def handler(request):
        seen.append(request)
        assert request.headers['authorization']=='Bearer '+token
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'tools':[]}})
    cfg=SimpleNamespace(upstream_url=endpoint,mcp_upstream_protocol_version='2025-11-25',
                        mcp_max_response_bytes=1024*1024,mcp_upstream_timeout_seconds=5)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler),
            auth=FixedEndpointBearer(endpoint,token),follow_redirects=False,trust_env=False) as client:
        result=await forward_json(client,cfg,{'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}})
    assert result['result']['tools']==[] and token not in str(result) and len(seen)==1


@pytest.mark.asyncio
@pytest.mark.parametrize('location',['https://other.example/mcp','https://mcp.example.com/other'])
async def test_transport_blocks_redirect_even_if_caller_enables_following(location):
    endpoint='https://mcp.example.com/mcp';seen=[]
    def handler(request):
        seen.append(request)
        return httpx.Response(302,headers={'location':location})
    guarded=FixedEndpointTransport(endpoint,httpx.MockTransport(handler))
    async with httpx.AsyncClient(transport=guarded,auth=FixedEndpointBearer(endpoint,'secret-token'),
                                 follow_redirects=True,trust_env=False) as client:
        with pytest.raises(ValueError):await client.post(endpoint,json={})
    assert len(seen)==1 and seen[0].url==httpx.URL(endpoint)


@pytest.mark.parametrize('url',['http://example.com/mcp','https://user:pass@example.com/mcp',
                                'https://example.com/mcp?q=token','https://example.com/mcp#x'])
def test_refuses_unsafe_configured_auth_endpoint(url):
    with pytest.raises(ValueError):FixedEndpointBearer(url,'synthetic-token')


def _replace_token(path,value,mode=0o640):
    temporary=path.with_name('.'+path.name+'.new');temporary.write_text(value);temporary.chmod(mode)
    os.replace(temporary,path)


@pytest.mark.asyncio
async def test_rotated_token_file_is_picked_up_after_atomic_replace(tmp_path,monkeypatch):
    endpoint='https://mcp.example.com/mcp';path=tmp_path/'upstream-token'
    path.write_text('synthetic-access-one\n');path.chmod(0o640);seen=[]
    clock=[1000.0]
    monkeypatch.setattr('interceptor.upstream_auth.time.monotonic',lambda:clock[0])
    auth=FixedEndpointBearer(endpoint,load_bearer_file(path),token_file=path)
    def handler(request):
        seen.append(request.headers['authorization']);return httpx.Response(200,json={})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler),auth=auth,
                                 follow_redirects=False,trust_env=False) as client:
        await client.post(endpoint,json={})
        _replace_token(path,'synthetic-access-two')
        await client.post(endpoint,json={})          # within the reload interval: cached
        clock[0]+=2;await client.post(endpoint,json={})
        # An unsafe replacement is refused and the last good token is kept.
        _replace_token(path,'synthetic-access-three',mode=0o644)
        clock[0]+=2;await client.post(endpoint,json={})
        _replace_token(path,'synthetic-access-four')
        clock[0]+=2;await client.post(endpoint,json={})
    assert seen==['Bearer synthetic-access-one','Bearer synthetic-access-one','Bearer synthetic-access-two',
                  'Bearer synthetic-access-two','Bearer synthetic-access-four']


def test_reload_failure_never_logs_token(tmp_path,monkeypatch,caplog):
    path=tmp_path/'upstream-token';path.write_text('synthetic-access-one');path.chmod(0o640)
    clock=[0.0];monkeypatch.setattr('interceptor.upstream_auth.time.monotonic',lambda:clock[0])
    auth=FixedEndpointBearer('https://mcp.example.com/mcp','synthetic-access-one',token_file=path)
    _replace_token(path,'bad token with spaces')
    clock[0]+=5
    assert auth.current_token()=='synthetic-access-one'
    assert 'bad token' not in caplog.text and 'synthetic-access' not in caplog.text
    with pytest.raises(ValueError):FixedEndpointBearer('https://mcp.example.com/mcp','t',token_file='relative')
