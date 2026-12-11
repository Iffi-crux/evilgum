"""Durable reconciliation of gateway intent and provider-side outcomes."""
from __future__ import annotations
import sqlite3, time
from pathlib import Path
from interceptor import group_commit
from interceptor.security_storage import ClosingConnection

TERMINAL={'COMPLETED','REJECTED','ROLLED_BACK'}
TRANSITIONS={
 'INTENDED':{'ACCEPTED','COMPLETED','REJECTED','UNKNOWN'},
 'ACCEPTED':{'COMPLETED','REJECTED','UNKNOWN'},
 'UNKNOWN':{'ACCEPTED','COMPLETED','REJECTED','ROLLED_BACK'},
 'COMPLETED':{'ROLLED_BACK'}, 'REJECTED':set(), 'ROLLED_BACK':set()}

class OutcomeLedger:
    def __init__(self,path:str|Path,clock=time.time):
        self.path=str(path); self.clock=clock
        with self._db() as d: d.executescript('''
        CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY,tenant TEXT,coordinates TEXT,state TEXT,created INTEGER,updated INTEGER,provider_receipt TEXT);
        CREATE TABLE IF NOT EXISTS outcome_events(event_id TEXT PRIMARY KEY,intent_id TEXT,state TEXT,at INTEGER,detail TEXT);
        ''')
    def _db(self): return sqlite3.connect(self.path,timeout=5,factory=ClosingConnection)
    # intend/apply share one durable commit with concurrent requests (group commit)
    # and return only once their own write is committed.
    def intend(self,intent_id,tenant,coordinates):
        now=int(self.clock())
        group_commit.run(self.path,lambda d: d.execute('INSERT INTO intents VALUES(?,?,?,?,?,?,NULL)',
            (intent_id,tenant,coordinates,'INTENDED',now,now)))
    def apply(self,event_id,intent_id,state,detail='',provider_receipt=None):
        if state not in TRANSITIONS: raise ValueError('invalid outcome state')
        now=int(self.clock())
        def write(d):
            prior=d.execute('SELECT intent_id,state,detail FROM outcome_events WHERE event_id=?',(event_id,)).fetchone()
            if prior:
                return 'DUPLICATE' if tuple(prior)==(intent_id,state,detail) else 'CONFLICT'
            row=d.execute('SELECT state FROM intents WHERE id=?',(intent_id,)).fetchone()
            if not row: return 'ORPHAN'
            old=row[0]
            if state==old: d.execute('INSERT INTO outcome_events VALUES(?,?,?,?,?)',(event_id,intent_id,state,now,detail)); return old
            if state not in TRANSITIONS[old]: return 'INVALID_TRANSITION'
            d.execute('INSERT INTO outcome_events VALUES(?,?,?,?,?)',(event_id,intent_id,state,now,detail))
            d.execute('UPDATE intents SET state=?,updated=?,provider_receipt=COALESCE(?,provider_receipt) WHERE id=?',(state,now,provider_receipt,intent_id)); return state
        return group_commit.run(self.path,write)
    def mark_stale_unknown(self,after_seconds):
        cutoff=int(self.clock())-after_seconds
        with self._db() as d:
            d.execute('BEGIN IMMEDIATE')
            ids=[r[0] for r in d.execute("SELECT id FROM intents WHERE state IN ('INTENDED','ACCEPTED') AND updated<?",(cutoff,))]
            for ident in ids:
                d.execute("UPDATE intents SET state='UNKNOWN',updated=? WHERE id=?",(int(self.clock()),ident))
        return ids
    def get(self,intent_id):
        with self._db() as d:
            r=d.execute('SELECT id,tenant,coordinates,state,created,updated,provider_receipt FROM intents WHERE id=?',(intent_id,)).fetchone()
        return dict(zip(('id','tenant','coordinates','state','created','updated','provider_receipt'),r)) if r else None

