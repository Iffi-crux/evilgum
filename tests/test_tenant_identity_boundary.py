import jwt
import pytest
from fastapi.testclient import TestClient
from tests.conftest import make_token


@pytest.mark.parametrize('claims', [{}, {'tenant':None}, {'tenant':''}, {'tenant':[]},
    {'tenant':{'id':'A'}}, {'tenant':1}, {'tenant':'A','org':'B'}, {'tenant':'A','tid':'B'}])
def test_missing_malformed_or_conflicting_tenant_cannot_dispatch(build,claims):
    app,deps,upstream,priv=build(roles={'agent-1':['calculate_math']},cfg_overrides={'require_tenant_claim':True})
    payload=jwt.decode(make_token(priv),options={'verify_signature':False})
    payload.update(claims)
    token=jwt.encode(payload,priv,algorithm='RS256')
    with TestClient(app) as client:
        result=client.post('/rpc',headers={'Authorization':'Bearer '+token},json={
            'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'calculate_math','arguments':{}}})
    assert result.status_code==401 and not upstream.called


@pytest.mark.parametrize('tenant', ['A','B'])
def test_equal_agent_names_do_not_grant_cross_tenant_access(build,tenant):
    app,deps,upstream,priv=build(roles={('A','same-agent'):['calculate_math']},cfg_overrides={'require_tenant_claim':True})
    with TestClient(app) as client:
        result=client.post('/rpc',headers={'Authorization':'Bearer '+make_token(priv,sub='same-agent',tenant=tenant)},
                           json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'calculate_math','arguments':{}}})
    assert upstream.called == (tenant=='A')
    assert ('error' not in result.json()) == (tenant=='A')
