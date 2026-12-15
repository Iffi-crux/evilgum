"""Tenant-scoped metadata inventory of validated, mediated gateway activity."""
import hashlib
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from interceptor import group_commit

KINDS={'agents':'agent','tools':'tool','actions':'action'}
STATES={'OBSERVED','DISPATCH_INTENT','REJECTED','HANDLED_LOCALLY','RESPONSE_RETURNED','UNKNOWN_OUTCOME'}
TABLES={'inventory_profile','inventory_tenants','inventory_events','inventory_entities'}


def coordinate(value):
    if not isinstance(value,str) or not 1<=len(value)<=512 or any(ord(c)<32 for c in value):
        raise ValueError('Invalid inventory coordinate')
    return value


def hashed(value):
    return hashlib.sha256(value.encode()).hexdigest()


class InventoryStore:
    def __init__(self,path,*,max_events=100000,clock=time.time,rolling=False):
        if type(max_events) is not int or not 1<=max_events<=1000000:raise ValueError('Invalid inventory capacity')
        # rolling: keep the newest max_events events per tenant instead of refusing
        # requests once full (entity first/last-seen counts are kept in full).
        self.path,self.max_events,self.clock,self.rolling=str(path),max_events,clock,rolling is True
        Path(path).parent.mkdir(parents=True,exist_ok=True)
        db=sqlite3.connect(path)
        try:db.execute('PRAGMA journal_mode=WAL')   # one fsync per (group) commit; readers never wait
        finally:db.close()
        with self.connect() as db:
            present={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if present & TABLES and not TABLES <= present:raise RuntimeError('Incomplete inventory state')
            if TABLES <= present:self._check(db)
            db.execute('CREATE TABLE IF NOT EXISTS inventory_profile (singleton INTEGER PRIMARY KEY CHECK(singleton=1))')
            db.execute('INSERT OR IGNORE INTO inventory_profile VALUES (1)')
            db.execute('CREATE TABLE IF NOT EXISTS inventory_tenants (tenant TEXT PRIMARY KEY, sequence INTEGER NOT NULL)')
            db.execute('''CREATE TABLE IF NOT EXISTS inventory_events (
                tenant TEXT NOT NULL, seq INTEGER NOT NULL, agent TEXT NOT NULL, session_digest TEXT NOT NULL,
                method TEXT NOT NULL, tool TEXT, action TEXT, policy_version TEXT,
                provider_digest TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(tenant,seq))''')
            db.execute('''CREATE TABLE IF NOT EXISTS inventory_entities (
                tenant TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
                first_seq INTEGER NOT NULL,last_seq INTEGER NOT NULL,observations INTEGER NOT NULL,
                PRIMARY KEY(tenant,kind,name))''')
            for field in ('agent','tool','action'):
                db.execute(f'CREATE INDEX IF NOT EXISTS inventory_by_{field} ON inventory_events(tenant,{field},seq)')
            db.execute('CREATE INDEX IF NOT EXISTS inventory_entity_page ON inventory_entities(tenant,kind,first_seq)')

    @contextmanager
    def connect(self):
        db=sqlite3.connect(Path(self.path).resolve().as_uri()+'?mode=rw',uri=True,timeout=5)
        db.row_factory=sqlite3.Row
        try:
            db.execute('PRAGMA synchronous=FULL')
            with db:yield db
        finally:db.close()

    @staticmethod
    def _check(db):
        if db.execute('SELECT singleton FROM inventory_profile WHERE singleton=1').fetchone() is None:
            raise RuntimeError('Inventory profile missing')
        for table in TABLES:
            db.execute('SELECT 1 FROM '+table+' LIMIT 0')

    def check(self):
        with self.connect() as db:self._check(db)

    def begin(self,principal,*,method,tool=None,action=None,policy_version=None,provider,mode):
        tenant,agent=coordinate(principal.tenant_id),coordinate(principal.agent_id)
        coordinate(principal.session_id);coordinate(method)
        for value in (tool,action,policy_version):
            if value is not None:coordinate(value)
        if mode not in {'enforce','shadow'}:raise ValueError('Inventory requires enforce or shadow mode')
        now=int(self.clock())
        def write(db):
            self._check(db)
            row=db.execute('SELECT sequence FROM inventory_tenants WHERE tenant=?',(tenant,)).fetchone()
            seq=(row[0] if row else 0)+1
            if seq>self.max_events:
                if not self.rolling:raise RuntimeError('Tenant inventory capacity reached')
                db.execute('DELETE FROM inventory_events WHERE tenant=? AND seq<=?',(tenant,seq-self.max_events))
            db.execute('INSERT OR REPLACE INTO inventory_tenants VALUES (?,?)',(tenant,seq))
            db.execute('INSERT INTO inventory_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (tenant,seq,agent,hashed(principal.session_id),method,tool,action,policy_version,hashed(provider),mode,'OBSERVED',now,now))
            for kind,name in [('agent',agent),('tool',tool),('action',action)]:
                if name is not None:
                    db.execute('''INSERT INTO inventory_entities VALUES (?,?,?,?,?,1)
                        ON CONFLICT(tenant,kind,name) DO UPDATE SET last_seq=excluded.last_seq,
                        observations=inventory_entities.observations+1''',(tenant,kind,name,seq,seq))
            return (tenant,seq)
        # Shares one durable commit with concurrent requests; returns once committed.
        return group_commit.run(self.path,write)

    def dispatch(self,event):
        now=int(self.clock())
        def write(db):
            self._check(db)
            if db.execute("UPDATE inventory_events SET status='DISPATCH_INTENT',updated_at=? WHERE tenant=? AND seq=? AND status='OBSERVED'",
                          (now,*event)).rowcount!=1:raise RuntimeError('Inventory dispatch state mismatch')
        group_commit.run(self.path,write)

    def complete(self,event,*,dispatched,failed):
        status=('UNKNOWN_OUTCOME' if failed else 'RESPONSE_RETURNED') if dispatched else ('REJECTED' if failed else 'HANDLED_LOCALLY')
        expected='DISPATCH_INTENT' if dispatched else 'OBSERVED'
        now=int(self.clock())
        def write(db):
            self._check(db)
            if db.execute('UPDATE inventory_events SET status=?,updated_at=? WHERE tenant=? AND seq=? AND status=?',
                (status,now,*event,expected)).rowcount!=1:raise RuntimeError('Inventory completion state mismatch')
        group_commit.run(self.path,write)

    def query(self,tenant,kind,*,after_seq=0,limit=50,agent=None,tool=None,action=None,status=None):
        coordinate(tenant)
        if kind not in {*KINDS,'events'}:raise ValueError('Unknown inventory view')
        if type(after_seq) is not int or not 0<=after_seq<2**63 or type(limit) is not int or not 1<=limit<=200:
            raise ValueError('Invalid inventory pagination')
        filters={'agent':agent,'tool':tool,'action':action,'status':status}
        for field,value in filters.items():
            if value is not None:
                coordinate(value)
                if kind!='events':raise ValueError('Filters are supported only for events')
                if field=='status' and value not in STATES:raise ValueError('Unknown inventory state')
        with self.connect() as db:
            self._check(db)
            if kind=='events':
                clauses=['tenant=?','seq>?'];values=[tenant,after_seq]
                for field,value in filters.items():
                    if value is not None:clauses.append(field+'=?');values.append(value)
                rows=db.execute('SELECT seq,agent,session_digest,method,tool,action,policy_version,provider_digest,mode,status,created_at,updated_at '
                    +'FROM inventory_events WHERE '+' AND '.join(clauses)+' ORDER BY seq LIMIT ?',(*values,limit+1)).fetchall()
                cursor='seq'
            else:
                rows=db.execute('SELECT name,first_seq,last_seq,observations FROM inventory_entities '
                    'WHERE tenant=? AND kind=? AND first_seq>? ORDER BY first_seq LIMIT ?',
                    (tenant,KINDS[kind],after_seq,limit+1)).fetchall()
                cursor='first_seq'
            total=db.execute('SELECT sequence FROM inventory_tenants WHERE tenant=?',(tenant,)).fetchone()
        more=len(rows)>limit;items=[dict(r) for r in rows[:limit]]
        return {'tenant':tenant,'view':kind,'items':items,'next_after_seq':items[-1][cursor] if more else None,
            'observations_retained':total[0] if total else 0,'capacity':self.max_events,
            'scope':'validated_gateway_requests_only','provider_completion_verified':False}


def configured_inventory(environment,path):
    required=environment.get('INVENTORY_REQUIRED','false')
    if required not in {'true','false'}:raise ValueError('INVENTORY_REQUIRED must be true or false')
    active=False
    if Path(path).exists():
        with sqlite3.connect(path) as db:
            active=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='inventory_profile'").fetchone() is not None
    if active and required!='true':raise ValueError('Activated inventory cannot be disabled silently')
    if required=='true':
        rolling=environment.get('INVENTORY_ROLLING','false')
        if rolling not in {'true','false'}:raise ValueError('INVENTORY_ROLLING must be true or false')
        return InventoryStore(path,max_events=int(environment.get('INVENTORY_MAX_EVENTS_PER_TENANT','100000')),rolling=rolling=='true')
    return None
