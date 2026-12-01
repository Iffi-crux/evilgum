"""Durable reconciliation of gateway intent and provider-side outcomes."""
from __future__ import annotations
import sqlite3, time
from pathlib import Path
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
    def intend(self,intent_id,tenant,coordinates):
        now=int(self.clock())
        with self._db() as d: d.execute('INSERT INTO intents VALUES(?,?,?,?,?,?,NULL)',(intent_id,tenant,coordinates,'INTENDED',now,now))
    def apply(self,event_id,intent_id,state,detail='',provider_receipt=None):
        if state not in TRANSITIONS: raise ValueError('invalid outcome state')
        now=int(self.clock()); d=self._db()
        try:
            d.execute('BEGIN IMMEDIATE')
            prior=d.execute('SELECT intent_id,state,detail FROM outcome_events WHERE event_id=?',(event_id,)).fetchone()
            if prior:
                d.rollback()
                return 'DUPLICATE' if prior==(intent_id,state,detail) else 'CONFLICT'
            row=d.execute('SELECT state FROM intents WHERE id=?',(intent_id,)).fetchone()
            if not row: d.rollback(); return 'ORPHAN'
            old=row[0]
            if state==old: d.execute('INSERT INTO outcome_events VALUES(?,?,?,?,?)',(event_id,intent_id,state,now,detail)); d.commit(); return old
            if state not in TRANSITIONS[old]: d.rollback(); return 'INVALID_TRANSITION'
            d.execute('INSERT INTO outcome_events VALUES(?,?,?,?,?)',(event_id,intent_id,state,now,detail))
            d.execute('UPDATE intents SET state=?,updated=?,provider_receipt=COALESCE(?,provider_receipt) WHERE id=?',(state,now,provider_receipt,intent_id)); d.commit(); return state
        finally: d.close()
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

