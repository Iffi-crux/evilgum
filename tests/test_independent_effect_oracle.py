import asyncio
from pathlib import Path
import sqlite3
import subprocess
import sys
import httpx
import pytest
from tests.conftest import make_token
from tests.test_runtime_security import runtime, credentials


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['allowed_and_replay','missing_approval','timeout_after_effect'])
async def test_independent_destination_state(build,runtime,tmp_path,case):
    process=subprocess.Popen([sys.executable,'-m','tests.effect_provider_process',str(tmp_path)],
                             cwd=Path(__file__).resolve().parents[1],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if (tmp_path/'port').exists(): break
            if process.poll() is not None: raise AssertionError(process.stderr.read().decode())
            await asyncio.sleep(.05)
        port=int((tmp_path/'port').read_text())
        records=[]
        class Audit:
            def append(self,event): records.append(event)
        async with httpx.AsyncClient(timeout=.2) as upstream:
            app,deps,_,priv=build(roles={'agent-1':['calculate_math']},upstream=upstream,audit=Audit(),
                                 cfg_overrides={'upstream_url':f'http://127.0.0.1:{port}/mcp'})
            deps.action_policy=runtime.policy; deps.runtime_security=runtime
            args={'workspace':'test','a':7,'b':3}
            if case=='timeout_after_effect': args['delay']=True
            headers=credentials(runtime,args)
            if case=='missing_approval': headers.pop('x-evilgum-approval')
            headers.update({'Authorization':'Bearer '+make_token(priv),'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
            payload={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'calculate_math','arguments':args}}
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://gateway') as client:
                response=await client.post('/mcp',json=payload,headers=headers)
                assert ('error' not in response.json()) == (case=='allowed_and_replay')
                if case=='timeout_after_effect':
                    assert response.status_code==502
                    intent=next(e['intent_id'] for e in records if e['outcome']=='authorized_intent')
                    assert runtime.outcomes.get(intent)['state']=='UNKNOWN'
                # Inspect destination-owned committed state, not a gateway log or receipt.
                with sqlite3.connect(tmp_path/'effects.db') as db:
                    assert db.execute('SELECT value FROM effects').fetchall()==([] if case=='missing_approval' else [(7,)])
                assert 'error' in (await client.post('/mcp',json=payload,headers=headers)).json()
                await asyncio.sleep(.65 if case=='timeout_after_effect' else 0)
                direct=await upstream.post(f'http://127.0.0.1:{port}/mcp',json=payload)
                assert direct.status_code==403
                with sqlite3.connect(tmp_path/'effects.db') as db:
                    assert db.execute('SELECT count(*) FROM effects').fetchone()[0]==(0 if case=='missing_approval' else 1)
    finally:
        process.terminate(); process.wait(timeout=5)
        process.stderr.close()
