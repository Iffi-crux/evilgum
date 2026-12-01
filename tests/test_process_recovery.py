"""Independent OS processes and SQLite backup/restore; not a fleet claim."""
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from interceptor.approvals import ApprovalStore
from interceptor.delegation import DelegationAuthority

ROOT=Path(__file__).resolve().parents[1]
COORDS=dict(tenant='test',agent='worker',tool='synthetic',action='write',resources={'id':'1'},arguments={})


def test_one_approval_across_independent_processes(tmp_path):
    path=tmp_path/'state.db'; store=ApprovalStore(path)
    approval=store.issue(**COORDS,approver='test-operator')
    script="import json,sys; from interceptor.approvals import ApprovalStore; x=json.load(sys.stdin); print(int(ApprovalStore(x['path']).consume(x['token'],**x['coords'])[0]))"
    payload=json.dumps(dict(path=str(path),token=approval['token'],coords=COORDS))
    processes=[subprocess.Popen([sys.executable,'-c',script],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(6)]
    try:
        for process in processes:
            process.stdin.write(payload); process.stdin.close(); process.stdin=None
        results=[]
        for process in processes:
            out,err=process.communicate(timeout=30)
            assert process.returncode==0,err
            results.append(int(out.strip()))
        assert sum(results)==1
    finally:
        for process in processes:
            if process.poll() is None: process.kill(); process.wait(timeout=5)


def test_process_crash_does_not_commit_partial_approval(tmp_path):
    path=tmp_path/'state.db'; store=ApprovalStore(path)
    approval=store.issue(**COORDS,approver='test-operator')
    script="import json,sys,sqlite3,os; x=json.load(sys.stdin); d=sqlite3.connect(x['path']); d.execute('BEGIN IMMEDIATE'); d.execute('UPDATE approvals SET consumed=1 WHERE id=?',(x['id'],)); os._exit(0)"
    result=subprocess.run([sys.executable,'-c',script],cwd=ROOT,input=json.dumps({'path':str(path),'id':approval['approval_id']}),text=True,capture_output=True,timeout=15)
    assert result.returncode==0
    assert ApprovalStore(path).consume(approval['token'],**COORDS)[0]


def test_consistent_backup_restore_preserves_security_decisions(tmp_path):
    path=tmp_path/'state.db'; restored=tmp_path/'restored.db'; store=ApprovalStore(path)
    approval=store.issue(**COORDS,approver='test-operator')
    assert store.consume(approval['token'],**COORDS)[0]
    authority=DelegationAuthority(b'synthetic-process-test-key-32bytes',path=path)
    root=authority.issue_root(tenant='test',subject='worker',capabilities=['read'],session_id='session')
    child=authority.delegate(root,subject='child',capabilities=['read'])
    authority.revoke(root)
    source=sqlite3.connect(path); destination=sqlite3.connect(restored)
    try: source.backup(destination)
    finally: source.close(); destination.close()
    assert not ApprovalStore(restored).consume(approval['token'],**COORDS)[0]
    import pytest
    with pytest.raises(ValueError,match='revoked'):
        DelegationAuthority(b'synthetic-process-test-key-32bytes',path=restored).verify(child)
