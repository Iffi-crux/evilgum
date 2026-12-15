"""Durable one-time approvals bound to exact action arguments."""
from __future__ import annotations
import hashlib, json, secrets, sqlite3, time
from pathlib import Path
from interceptor.security_storage import ClosingConnection

def argument_digest(arguments) -> str:
    raw=json.dumps(arguments,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
    return hashlib.sha256(raw).hexdigest()

class ApprovalStore:
    def __init__(self,path: str|Path,clock=time.time):
        self.path=str(path); self.clock=clock
        with self._db() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS approvals(
              id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, tenant TEXT NOT NULL,
              agent TEXT NOT NULL, tool TEXT NOT NULL, action TEXT NOT NULL,
              resources TEXT NOT NULL, args_digest TEXT NOT NULL, approver TEXT NOT NULL,
              expires INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0,
              revoked INTEGER NOT NULL DEFAULT 0, consumed_at INTEGER);
            CREATE TABLE IF NOT EXISTS emergency_revocations(
              tenant TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
              created INTEGER NOT NULL, PRIMARY KEY(tenant,kind,value));
            ''')
    def _db(self):
        db=sqlite3.connect(self.path,timeout=5,isolation_level=None,factory=ClosingConnection)
        db.execute('PRAGMA journal_mode=WAL'); db.execute('PRAGMA synchronous=FULL'); return db
    def issue(self,*,tenant,agent,tool,action,resources,arguments,approver,ttl_seconds=300):
        if not all(isinstance(v,str) and v for v in (tenant,agent,tool,action,approver)): raise ValueError('approval coordinates required')
        if type(ttl_seconds) is not int or ttl_seconds<1 or ttl_seconds>3600: raise ValueError('approval ttl must be 1..3600 seconds')
        token=secrets.token_urlsafe(32); identifier=secrets.token_hex(12); now=int(self.clock())
        with self._db() as db:
            db.execute('INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,0,0,NULL)',(
                identifier,hashlib.sha256(token.encode()).hexdigest(),tenant,agent,tool,action,
                json.dumps(resources,sort_keys=True,separators=(",",":")),argument_digest(arguments),approver,now+ttl_seconds))
        return {"approval_id":identifier,"token":token,"expires_at":now+ttl_seconds}
    def revoke(self,approval_id):
        with self._db() as db: db.execute('UPDATE approvals SET revoked=1 WHERE id=?',(approval_id,))
    def revoke_for_tenant(self,approval_id,tenant):
        with self._db() as db:
            db.execute('UPDATE approvals SET revoked=1 WHERE id=? AND tenant=?',(approval_id,tenant))
    def emergency_revoke(self,tenant,kind,value):
        if kind not in {'agent','tool','tenant','session'}: raise ValueError('revocation kind must be agent, tool, tenant or session')
        with self._db() as db: db.execute('INSERT OR REPLACE INTO emergency_revocations VALUES(?,?,?,?)',(tenant,kind,value,int(self.clock())))
    def emergency_list(self,tenant):
        with self._db() as db:
            return [{'kind':k,'value':v,'created':c} for k,v,c in db.execute(
                'SELECT kind,value,created FROM emergency_revocations WHERE tenant=? ORDER BY created',(tenant,))]
    def lift_emergency(self,tenant,kind,value):
        """Undo an emergency stop (phase 32): calls covered only by it may run again."""
        if kind not in {'agent','tool','tenant','session'}: raise ValueError('revocation kind must be agent, tool, tenant or session')
        with self._db() as db:
            return db.execute('DELETE FROM emergency_revocations WHERE tenant=? AND kind=? AND value=?',(tenant,kind,value)).rowcount==1
    def active_stop(self,tenant,agent,session=None,tools=()):
        """EG-07: the kind of the emergency stop covering this caller, or None.

        Principal-wide kinds (tenant, agent, session) first; then a tool stop on any of ``tools``."""
        db=self._db()
        try:
            rows={(k,v) for k,v in db.execute(
                'SELECT kind,value FROM emergency_revocations WHERE tenant=? AND kind IN (?,?,?,?)',
                (tenant,'tenant','agent','session','tool'))}
        finally:
            db.close()
        if any(k=='tenant' for k,_ in rows): return 'tenant'
        if ('agent',agent) in rows: return 'agent'
        if session and ('session',session) in rows: return 'session'
        if any(('tool',t) in rows for t in tools): return 'tool'
        return None
    def stopped_tools(self,tenant):
        """EG-07: tools under a tool stop in this tenant (hidden from tools/list)."""
        with self._db() as db:
            return {v for (v,) in db.execute('SELECT value FROM emergency_revocations WHERE tenant=? AND kind=?',(tenant,'tool'))}
    def revoke_agent_approvals(self,tenant,agent):
        with self._db() as db:
            db.execute('UPDATE approvals SET revoked=1 WHERE tenant=? AND agent=?',(tenant,agent))
    def consume_with_evidence(self,token,*,tenant,agent,tool,action,resources,arguments):
        digest=hashlib.sha256(token.encode()).hexdigest()
        db=self._db()
        try:
            db.execute('BEGIN IMMEDIATE')
            now=int(self.clock())
            if db.execute('SELECT 1 FROM emergency_revocations WHERE tenant=? AND (kind=? OR (kind=? AND value=?) OR (kind=? AND value=?))',(tenant,'tenant','agent',agent,'tool',tool)).fetchone():
                db.rollback(); return False,'emergency revocation active',None
            row=db.execute('SELECT id,tenant,agent,tool,action,resources,args_digest,expires,consumed,revoked FROM approvals WHERE token_hash=?',(digest,)).fetchone()
            if not row: db.rollback(); return False,'unknown approval',None
            ident,t,a,to,act,res,argd,exp,used,revoked=row
            expected=(tenant,agent,tool,action,json.dumps(resources,sort_keys=True,separators=(",",":")),argument_digest(arguments))
            if revoked or used or exp<=now or (t,a,to,act,res,argd)!=expected:
                db.rollback(); return False,'approval expired, consumed, revoked, or coordinates changed',None
            changed=db.execute('UPDATE approvals SET consumed=1,consumed_at=? WHERE id=? AND consumed=0',(now,ident)).rowcount
            db.commit(); return (True,'approved once',ident) if changed==1 else (False,'approval race lost',None)
        finally: db.close()

    def consume(self,token,**coordinates):
        ok, reason, _ = self.consume_with_evidence(token, **coordinates)
        return ok, reason

    def status(self, approval_id, tenant):
        with self._db() as db:
            row=db.execute('SELECT agent,tool,expires,consumed,revoked FROM approvals WHERE id=? AND tenant=?',
                           (approval_id,tenant)).fetchone()
        if row is None: return None
        agent,tool,expires,consumed,revoked=row
        state=('consumed' if consumed else 'revoked' if revoked or self.is_revoked(tenant,agent,tool)
               else 'expired' if expires<=int(self.clock()) else 'pending')
        return dict(approval_id=approval_id,agent=agent,tool=tool,expires_at=expires,status=state)

    def recover(self,approval_id,*,tenant,agent,tool,action,resources,arguments):
        """Rotate a lost token, preserving the same grant and original deadline.

        Serializes with consumption: recovery never revives a used approval.
        The operator must reauthorize the supplied action before invoking this.
        """
        token=secrets.token_urlsafe(32)
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            now=int(self.clock())
            row=db.execute('SELECT agent,tool,action,resources,args_digest,expires,consumed,revoked FROM approvals WHERE id=? AND tenant=?',
                           (approval_id,tenant)).fetchone()
            expected=(agent,tool,action,json.dumps(resources,sort_keys=True,separators=(',',':')),argument_digest(arguments))
            revoked=db.execute('SELECT 1 FROM emergency_revocations WHERE tenant=? AND (kind=? OR (kind=? AND value=?) OR (kind=? AND value=?))',
                               (tenant,'tenant','agent',agent,'tool',tool)).fetchone()
            if row is None or row[:5]!=expected or row[5]<=now or row[6] or row[7] or revoked:
                raise ValueError('approval is unavailable for recovery')
            db.execute('UPDATE approvals SET token_hash=? WHERE id=? AND tenant=?',
                       (hashlib.sha256(token.encode()).hexdigest(),approval_id,tenant))
            db.commit()
        return dict(approval_id=approval_id,token=token,expires_at=row[5])

    def is_revoked(self,tenant,agent,tool,session=None):
        db=self._db()
        try:
            if session:
                return db.execute('SELECT 1 FROM emergency_revocations WHERE tenant=? AND (kind=? OR (kind=? AND value=?) OR (kind=? AND value=?) OR (kind=? AND value=?))', (tenant,'tenant','agent',agent,'tool',tool,'session',session)).fetchone() is not None
            return db.execute('SELECT 1 FROM emergency_revocations WHERE tenant=? AND (kind=? OR (kind=? AND value=?) OR (kind=? AND value=?))', (tenant,'tenant','agent',agent,'tool',tool)).fetchone() is not None
        finally:
            db.close()

