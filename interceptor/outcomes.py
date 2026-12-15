"""Durable reconciliation of gateway intent and provider-side outcomes.

States (EG-17). Each is recorded as itself; none stands in for another:

* INTENDED: authorized and recorded; the provider has not answered yet.
* ACCEPTED: the provider answered the exchange. That is not proof of an effect.
* COMPLETED / REJECTED / ROLLED_BACK: a provider-signed receipt, verified against
  this exact intent, said so.
* UNKNOWN: a failure, timeout or missed receipt deadline. The effect may or may
  not have happened. It is never replayed automatically; only signed evidence
  (a late receipt) or an operator moves it on.

Receipt-required intents carry a deadline in ``intent_deadlines``, a side table,
so the ``intents`` table keeps the column layout the previous release writes
(rollback stays possible). ``overdue_at`` records when the scheduled
reconciliation (interceptor.outcome_reconciler) flagged an intent, so each one
alerts once.
"""
from __future__ import annotations
import json, sqlite3, time
from pathlib import Path
from interceptor import group_commit
from interceptor.security_storage import ClosingConnection

TERMINAL={'COMPLETED','REJECTED','ROLLED_BACK'}
TRANSITIONS={
 'INTENDED':{'ACCEPTED','COMPLETED','REJECTED','UNKNOWN'},
 'ACCEPTED':{'COMPLETED','REJECTED','UNKNOWN'},
 'UNKNOWN':{'ACCEPTED','COMPLETED','REJECTED','ROLLED_BACK'},
 'COMPLETED':{'ROLLED_BACK'}, 'REJECTED':set(), 'ROLLED_BACK':set()}
STATES=tuple(TRANSITIONS)
OPEN=('INTENDED','ACCEPTED')
_INTENT='i.id,i.tenant,i.coordinates,i.state,i.created,i.updated,i.provider_receipt,x.receipt_required,x.deadline,x.overdue_at'
_FROM=' FROM intents i LEFT JOIN intent_deadlines x ON x.intent_id=i.id '


def _intent(row):
    value=dict(zip(('id','tenant','coordinates','state','created','updated','provider_receipt'),row[:7]))
    value.update(receipt_required=bool(row[7]),deadline=row[8],overdue=row[9] is not None,overdue_at=row[9])
    return value


def intent_tool(intent):
    """The tool an intent was recorded for (policy vocabulary, never an argument value), or None."""
    try:
        tool=json.loads(intent['coordinates']).get('tool')
    except (ValueError, TypeError, AttributeError):
        return None
    return tool if isinstance(tool,str) else None


class OutcomeLedger:
    def __init__(self,path:str|Path,clock=time.time):
        self.path=str(path); self.clock=clock
        with self._db() as d: d.executescript('''
        CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY,tenant TEXT,coordinates TEXT,state TEXT,created INTEGER,updated INTEGER,provider_receipt TEXT);
        CREATE TABLE IF NOT EXISTS outcome_events(event_id TEXT PRIMARY KEY,intent_id TEXT,state TEXT,at INTEGER,detail TEXT);
        CREATE TABLE IF NOT EXISTS intent_deadlines(intent_id TEXT PRIMARY KEY,receipt_required INTEGER NOT NULL,deadline INTEGER,overdue_at INTEGER);
        CREATE INDEX IF NOT EXISTS intents_by_state ON intents(state,updated);
        CREATE INDEX IF NOT EXISTS intents_by_tenant ON intents(tenant,created);
        CREATE INDEX IF NOT EXISTS intent_deadlines_due ON intent_deadlines(overdue_at,deadline);
        ''')
    def _db(self): return sqlite3.connect(self.path,timeout=5,factory=ClosingConnection)
    # intend/apply share one durable commit with concurrent requests (group commit)
    # and return only once their own write is committed.
    def intend(self,intent_id,tenant,coordinates,*,receipt_deadline_seconds=None):
        now=int(self.clock())
        def write(d):
            d.execute('INSERT INTO intents(id,tenant,coordinates,state,created,updated,provider_receipt) VALUES(?,?,?,?,?,?,NULL)',
                (intent_id,tenant,coordinates,'INTENDED',now,now))
            if receipt_deadline_seconds is not None:
                d.execute('INSERT INTO intent_deadlines VALUES(?,1,?,NULL)',(intent_id,now+int(receipt_deadline_seconds)))
        group_commit.run(self.path,write)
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
    def due(self,stale_after,*,limit=500):
        """Intents the scheduled reconciliation must look at, oldest first, not yet flagged:
        receipt-required intents past their deadline without a final state, and any
        intent still INTENDED (no provider answer recorded) for stale_after seconds."""
        now=int(self.clock())
        with self._db() as d:
            rows=d.execute('SELECT '+_INTENT+_FROM+"WHERE x.overdue_at IS NULL AND x.deadline<=? "
                "AND i.state IN ('INTENDED','ACCEPTED','UNKNOWN') ORDER BY x.deadline LIMIT ?",(now,limit)).fetchall()
            rows+=d.execute('SELECT '+_INTENT+_FROM+"WHERE i.state='INTENDED' AND i.updated<=? AND x.intent_id IS NULL "
                "ORDER BY i.updated LIMIT ?",(now-int(stale_after),limit)).fetchall()
        return [_intent(r) for r in rows[:limit]]
    def mark_overdue(self,intent_id,reason):
        """Flag one due intent once: an open one (INTENDED/ACCEPTED) becomes UNKNOWN with
        an outcome event; an UNKNOWN one is only flagged. Returns the prior state, or
        None when there is nothing to do (resolved meanwhile, already flagged, missing).
        Nothing is dispatched: an uncertain effect is never replayed."""
        now=int(self.clock())
        def write(d):
            row=d.execute('SELECT i.state,x.overdue_at'+_FROM+'WHERE i.id=?',(intent_id,)).fetchone()
            if row is None or row[1] is not None: return None
            prior=row[0]
            if prior in OPEN:
                d.execute('INSERT OR IGNORE INTO outcome_events VALUES(?,?,?,?,?)',('overdue:'+intent_id,intent_id,'UNKNOWN',now,reason))
                d.execute("UPDATE intents SET state='UNKNOWN',updated=? WHERE id=?",(now,intent_id))
            elif prior!='UNKNOWN':
                return None
            d.execute('INSERT INTO intent_deadlines VALUES(?,0,NULL,?) ON CONFLICT(intent_id) DO UPDATE SET overdue_at=excluded.overdue_at',
                (intent_id,now))
            return prior
        return group_commit.run(self.path,write)
    def mark_stale_unknown(self,after_seconds):
        """Open intents not updated for after_seconds become UNKNOWN (each with an outcome event)."""
        cutoff=int(self.clock())-after_seconds
        with self._db() as d:
            ids=[r[0] for r in d.execute("SELECT id FROM intents WHERE state IN ('INTENDED','ACCEPTED') AND updated<?",(cutoff,))]
        return [ident for ident in ids if self.mark_overdue(ident,'intent_stale') in OPEN]
    def get(self,intent_id):
        with self._db() as d:
            r=d.execute('SELECT '+_INTENT+_FROM+'WHERE i.id=?',(intent_id,)).fetchone()
        return _intent(r) if r else None
    def summary(self,tenant,limit=25):
        """One tenant's outcome view: counts per state, intents flagged overdue that are still
        UNKNOWN, and the most recent intents. Tool names and states only: no coordinates,
        resources, arguments or receipts."""
        with self._db() as d:
            counts={state:0 for state in STATES}
            for state,count in d.execute('SELECT state,COUNT(*) FROM intents WHERE tenant=? GROUP BY state',(tenant,)):
                counts[state]=count
            overdue=d.execute('SELECT COUNT(*)'+_FROM+"WHERE i.tenant=? AND x.overdue_at IS NOT NULL AND i.state='UNKNOWN'",
                (tenant,)).fetchone()[0]
            rows=d.execute('SELECT '+_INTENT+_FROM+'WHERE i.tenant=? ORDER BY i.created DESC,i.rowid DESC LIMIT ?',
                (tenant,limit)).fetchall()
        recent=[]
        for row in rows:
            intent=_intent(row)
            recent.append({'intent_id':intent['id'],'tool':intent_tool(intent),'state':intent['state'],
                'receipt_required':intent['receipt_required'],'deadline':intent['deadline'],
                'overdue':intent['overdue'],'created':intent['created'],'updated':intent['updated']})
        return {'tenant':tenant,'counts':counts,'overdue':overdue,'recent':recent,
                'states':{'ACCEPTED':'the provider answered; no receipt proves the effect',
                          'COMPLETED':'a verified provider receipt proves the effect',
                          'UNKNOWN':'failed, timed out or overdue; the effect may have happened; never replayed'}}
