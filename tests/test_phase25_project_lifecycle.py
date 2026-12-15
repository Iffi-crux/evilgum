import copy
import json
import sqlite3
import time
import httpx
import pytest
from interceptor.project_trust import ProjectTrustGuard,configured_project_trust
from tests.test_phase24_project_trust import setup,DOC,URL
from tests.conftest import make_token

REV='a'*40

def activate(setup):
    publish,load,paths,tmp=setup;now=[int(time.time())]
    doc=copy.deepcopy(DOC);doc['trust']=dict(repository_revision=REV,issued_at=now[0],expires_at=now[0]+60)
    publish(doc);revision=tmp/'revision.txt';revision.write_text(REV)
    metadata=load(expected_revision=REV,clock=lambda:now[0])
    guard=ProjectTrustGuard(metadata,paths,revision,URL,tmp/'state.db',clock=lambda:now[0])
    return guard,now,revision,doc

@pytest.mark.parametrize('case',['config','manifest','signature','trust','revision','expired','future_clock',
    'missing_file','missing_state','missing_checkpoint','superseded','upstream'])
def test_trust_changes_fail_closed(setup,case):
    guard,now,revision,doc=activate(setup)
    publish,load,paths,tmp=setup
    guard.check(URL)
    if case in ('config','manifest','signature','trust'):
        path=paths[('config','manifest','signature','trust').index(case)];path.write_bytes(path.read_bytes()+b' ')
    if case=='revision':revision.write_text('b'*40)
    if case=='expired':now[0]+=60
    if case=='future_clock':now[0]-=1
    if case=='missing_file':paths[0].unlink()
    if case=='missing_state':(tmp/'state.db').unlink()
    if case in ('missing_checkpoint','superseded'):
        with sqlite3.connect(tmp/'state.db') as db:
            if case=='missing_checkpoint':db.execute('DELETE FROM security_values')
            else:db.execute("UPDATE security_values SET value=?",(json.dumps([99,'wrong','release']),))
    with pytest.raises((ValueError,OSError,sqlite3.Error)):guard.check('https://other.test/mcp' if case=='upstream' else URL)

@pytest.mark.parametrize('change',[{'expires_at':0},{'expires_at':True},{'issued_at':True},
    {'repository_revision':'b'*40},{'repository_revision':'not-a-revision'}, {'expires_at':10**12}])
def test_invalid_signed_lifecycle_does_not_advance(setup,change):
    publish,load,_,_=setup
    publish();load()
    now=int(time.time());doc=copy.deepcopy(DOC)
    doc['trust']=dict(repository_revision=REV,issued_at=now,expires_at=now+60)
    doc['trust'].update(change);publish(doc,revision=2)
    with pytest.raises(ValueError):load(expected_revision=REV)
    publish();assert load()['revision']==1

def test_activation_cannot_be_disabled_and_renewal_requires_new_revision(setup):
    guard,now,revision,doc=activate(setup);publish,load,paths,tmp=setup
    with pytest.raises(ValueError):configured_project_trust({},URL,tmp/'state.db')
    updated=copy.deepcopy(doc);updated['trust']['expires_at']+=60
    publish(updated,revision=1)
    with pytest.raises(ValueError):load(expected_revision=REV)
    publish(updated,revision=2);metadata=load(expected_revision=REV)
    renewed=ProjectTrustGuard(metadata,paths,revision,URL,tmp/'state.db')
    renewed.check(URL)
    with pytest.raises(ValueError):guard.check(URL)

@pytest.mark.asyncio
@pytest.mark.parametrize('case',['allowed','expiry','changed_file','between_checks'])
async def test_gateway_rechecks_trust_before_dispatch(build,setup,case):
    guard,now,_,_=activate(setup);_,_,paths,_=setup;effects=[]
    def provider(req):
        effects.append(1)
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})
    if case=='expiry':now[0]+=60
    if case=='changed_file':paths[0].write_bytes(paths[0].read_bytes()+b' ')
    if case=='between_checks':
        original=guard.check;calls=[]
        def change_after_first(url):
            calls.append(1)
            if len(calls)==2:paths[0].write_bytes(paths[0].read_bytes()+b' ')
            original(url)
        guard.check=change_after_first
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream,cfg_overrides={'upstream_url':URL})
        deps.project_trust=guard
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            response=await client.post('/mcp',headers={'Authorization':'Bearer '+make_token(priv),
                'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'},
                json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{
                    'name':'calculate_math','arguments':{'a':2,'b':3}}})
        assert len(effects)==int(case=='allowed')
        assert response.status_code==(200 if case=='allowed' else 503)
