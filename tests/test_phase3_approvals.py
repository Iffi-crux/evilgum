import pytest
from interceptor.approvals import ApprovalStore

def issue(store,**kw):
    base=dict(tenant='acme',agent='agent-1',tool='github',action='repository.delete',resources={'repo':'sandbox'},arguments={'confirm':True},approver='owner@acme')
    base.update(kw); return store.issue(**base)
def consume(store,token,**kw):
    base=dict(tenant='acme',agent='agent-1',tool='github',action='repository.delete',resources={'repo':'sandbox'},arguments={'confirm':True})
    base.update(kw); return store.consume(token,**base)

def test_exact_approval_runs_once(tmp_path):
    s=ApprovalStore(tmp_path/'a.db'); x=issue(s)
    assert consume(s,x['token'])[0]
    assert not consume(s,x['token'])[0]

@pytest.mark.parametrize('change',[
 {'tenant':'other'},{'agent':'other'},{'tool':'shell'},{'action':'repository.read'},
 {'resources':{'repo':'production'}},{'arguments':{'confirm':False}}])
def test_changed_coordinates_fail_before_use(tmp_path,change):
    s=ApprovalStore(tmp_path/'a.db'); x=issue(s)
    assert not consume(s,x['token'],**change)[0]
    assert consume(s,x['token'])[0]

def test_expiry_and_manual_revocation(tmp_path):
    now=[100]; s=ApprovalStore(tmp_path/'a.db',clock=lambda:now[0]); x=issue(s,ttl_seconds=1); now[0]=102
    assert not consume(s,x['token'])[0]
    now[0]=100; y=issue(s); s.revoke(y['approval_id']); assert not consume(s,y['token'])[0]

@pytest.mark.parametrize('kind,value',[('agent','agent-1'),('tool','github')])
def test_emergency_revocation_blocks_unused_approval(tmp_path,kind,value):
    s=ApprovalStore(tmp_path/'a.db'); x=issue(s); s.emergency_revoke('acme',kind,value)
    assert not consume(s,x['token'])[0]

def test_tokens_are_not_stored_in_plaintext(tmp_path):
    s=ApprovalStore(tmp_path/'a.db'); x=issue(s)
    assert x['token'] not in (tmp_path/'a.db').read_bytes().decode('latin1')

