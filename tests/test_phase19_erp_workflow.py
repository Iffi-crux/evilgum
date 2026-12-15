import copy
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
import httpx
import pytest
from interceptor.action_policy import ActionPolicyEngine
from interceptor.erp_workflow import ERPWorkflowAdapter, validate_transaction_policy
from tests.test_phase11_mediation import authorities, boundary, PROVIDER
from tests.test_runtime_security import runtime
from tests.conftest import make_token

ARGS=dict(transaction_id='invoice-1',company='company-a',currency='USD',amount_minor=5000,
          expected_version=1,from_state='approved',to_state='paid')
LIMITS=dict(companies=['company-a'],currencies=['USD'],max_amount_minor=10000,transitions=[['approved','paid']])


def policy(tenant='acme'):
    return ActionPolicyEngine({'enabled':True,'version':'v1','bindings':{'calculate_math':{
        'static_action':'invoice.pay','resources':{'company':'company','transaction':'transaction_id'},
        'transaction_policy':copy.deepcopy(LIMITS),'require_approval':True}},'rules':[{
        'effect':'allow','tenant':tenant,'agent':'agent-1','tool':'calculate_math','actions':['invoice.pay'],
        'resources':[{'company':'*','transaction':'*'}]}]})


class AtomicFixture:
    """Test-only trusted ERP store; deliberately not shipped as a connector."""
    def __init__(self,path):
        self.path=path
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS invoice(tenant,company,id,currency,amount,state,version)')
            if not db.execute('SELECT 1 FROM invoice').fetchone():
                db.execute('INSERT INTO invoice VALUES(?,?,?,?,?,?,?)',('acme','company-a','invoice-1','USD',5000,'approved',1))
    def compare_and_apply(self,*,tenant,agent,intent_id,transaction):
        a=transaction
        with sqlite3.connect(self.path) as db:
            db.execute('BEGIN IMMEDIATE')
            changed=db.execute('UPDATE invoice SET state=?,version=version+1 WHERE tenant=? AND company=? AND id=? AND currency=? AND amount=? AND state=? AND version=?',
                (a['to_state'],tenant,a['company'],a['transaction_id'],a['currency'],a['amount_minor'],a['from_state'],a['expected_version'])).rowcount
            if changed!=1:raise ValueError('trusted state conflict')
        return dict(transaction_id=a['transaction_id'],state=a['to_state'],version=a['expected_version']+1)
    def state(self):
        with sqlite3.connect(self.path) as db:return db.execute('SELECT state,version FROM invoice').fetchone()


def token(signer,args=ARGS,**overrides):
    values=dict(tenant='acme',agent='agent-1',tool='calculate_math',action='invoice.pay',
        resources={'company':args['company'],'transaction':args['transaction_id']},
        policy_version='v1',provider=PROVIDER,arguments=args)
    values.update(overrides);return signer.issue(**values)


@pytest.mark.parametrize('change',[{'amount_minor':True},{'amount_minor':1.5},{'amount_minor':-1},
    {'amount_minor':10001},{'currency':'EUR'},{'company':'other'},{'from_state':'draft'},
    {'expected_version':True},{'expected_version':-1},{'extra':'ignored'},{'transaction_id':''}])
def test_transaction_policy_denies_even_with_broad_grant(change):
    assert not policy().authorize('acme','agent-1','calculate_math',{**ARGS,**change}).allowed


@pytest.mark.parametrize('change',[{'companies':['*']},{'currencies':['usd']},{'max_amount_minor':True},
    {'transitions':[['paid','paid']]},{'transitions':[]},{'extra':1}])
def test_invalid_transaction_policy(change):
    with pytest.raises(ValueError):validate_transaction_policy({**LIMITS,**change})


@pytest.mark.parametrize('case',['valid','missing','modified','tenant','agent','version','stale_record',
    'forged_state','wrong_amount','restart','timeout','concurrent'])
def test_signed_adapter_and_atomic_state(tmp_path,case):
    signer,verifier=authorities();guard=boundary(tmp_path,verifier)
    backend=AtomicFixture(tmp_path/'erp.db');adapter=ERPWorkflowAdapter(guard,policy(),backend)
    args=copy.deepcopy(ARGS)
    if case=='stale_record':args['expected_version']=0
    if case=='wrong_amount':args['amount_minor']=6000
    if case=='forged_state':
        with sqlite3.connect(backend.path) as db:db.execute("UPDATE invoice SET state='draft'")
    proof=token(signer,args,**({'tenant':'other'} if case=='tenant' else {'agent':'other'} if case=='agent' else {'policy_version':'v0'} if case=='version' else {}))
    if case=='missing':proof=''
    if case=='modified':args['amount_minor']=5500
    if case=='timeout':
        execute=backend.compare_and_apply
        def uncertain(**kw):execute(**kw);raise TimeoutError('effect occurred')
        backend.compare_and_apply=uncertain
    try:
        if case=='concurrent':
            def run(_):
                worker_guard=boundary(tmp_path,verifier)
                try:
                    ERPWorkflowAdapter(worker_guard,policy(),backend).execute(token(signer), 'calculate_math',ARGS)
                    return True
                except ValueError:return False
                finally:worker_guard.ledger.close()
            with ThreadPoolExecutor(max_workers=2) as pool:assert sum(pool.map(run,range(2)))==1
        elif case in ('valid','restart'):
            assert adapter.execute(proof,'calculate_math',args)['version']==2
            if case=='restart':
                guard.ledger.close();guard=boundary(tmp_path,verifier)
                adapter=ERPWorkflowAdapter(guard,policy(),AtomicFixture(backend.path))
            with pytest.raises(ValueError):adapter.execute(proof,'calculate_math',args)
        else:
            with pytest.raises((ValueError,TimeoutError)):adapter.execute(proof,'calculate_math',args)
            if case=='timeout':
                with pytest.raises(ValueError):adapter.execute(proof,'calculate_math',args)
        expected=('paid',2) if case in ('valid','restart','timeout','concurrent') else ('draft',1) if case=='forged_state' else ('approved',1)
        assert backend.state()==expected
    finally:guard.ledger.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['allowed','amount','company','transition','missing_runtime','missing_approval','altered_approval'])
async def test_transaction_constraints_on_gateway(build,runtime,case):
    runtime.policy=policy('default');effects=[]
    def provider(req):
        effects.append(json.loads(req.content))
        return httpx.Response(200,json={'jsonrpc':'2.0','id':1,'result':{'content':[]}})
    class Audit:
        def append(self,event):pass
    args=copy.deepcopy(ARGS)
    approval=runtime.approvals.issue(tenant='default',agent='agent-1',tool='calculate_math',action='invoice.pay',
        resources={'company':'company-a','transaction':'invoice-1'},arguments=args,approver='operator')
    if case=='amount':args['amount_minor']=10001
    if case=='company':args['company']='other'
    if case=='transition':args['from_state']='draft'
    if case=='altered_approval':args['amount_minor']=6000
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream,audit=Audit())
        deps.action_policy=runtime.policy;deps.runtime_security=None if case=='missing_runtime' else runtime
        headers={'Authorization':'Bearer '+make_token(priv),'Accept':'application/json, text/event-stream',
                 'MCP-Protocol-Version':'2025-11-25'}
        if case!='missing_approval':headers['x-evilgum-approval']=approval['token']
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://test') as client:
            response=await client.post('/mcp',headers=headers,json={'jsonrpc':'2.0','id':1,'method':'tools/call',
                'params':{'name':'calculate_math','arguments':args}})
        assert len(effects)==int(case=='allowed')
        if case=='allowed':assert 'error' not in response.json()
        else:assert 'error' in response.json()
