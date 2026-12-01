"""Signed gateway attribution and enforcement-path coverage accounting."""
from __future__ import annotations
import base64, hashlib, hmac, json, time, uuid, sqlite3
from dataclasses import dataclass, asdict
from typing import Any

def _b64(data: bytes) -> str: return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def _unb64(data: str) -> bytes: return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))

@dataclass(frozen=True)
class GatewayIntent:
    intent_id: str; tenant: str; agent: str; tool: str; action: str
    resource_digest: str; policy_version: str; issued_at: int; expires_at: int
    provider: str = ""; argument_digest: str = ""

class GatewayAttestor:
    def __init__(self, secret: bytes, ttl_seconds: int = 60, clock=time.time):
        if len(secret) < 32: raise ValueError("attestation secret must be at least 32 bytes")
        self.secret=secret; self.ttl=ttl_seconds; self.clock=clock

    @staticmethod
    def resource_digest(resources: dict[str,str]) -> str:
        raw=json.dumps(resources,sort_keys=True,separators=(",",":")).encode()
        return hashlib.sha256(raw).hexdigest()

    def issue(self, tenant:str, agent:str, tool:str, action:str, resources:dict[str,str], policy_version:str, *, provider:str="", arguments=None, intent_id=None) -> str:
        now=int(self.clock()); intent=GatewayIntent(intent_id or str(uuid.uuid4()),tenant,agent,tool,action,
            self.resource_digest(resources),policy_version,now,now+self.ttl,provider,self.resource_digest(arguments))
        body=_b64(json.dumps(asdict(intent),sort_keys=True,separators=(",",":")).encode())
        sig=_b64(hmac.new(self.secret,body.encode(),hashlib.sha256).digest())
        return body+"."+sig

    def verify(self, token:str) -> GatewayIntent:
        try:
            body,sig=token.split(".",1)
            if _b64(_unb64(sig)) != sig: raise ValueError("non-canonical signature")
            expected=hmac.new(self.secret,body.encode(),hashlib.sha256).digest()
            if not hmac.compare_digest(expected,_unb64(sig)): raise ValueError("invalid signature")
            intent=GatewayIntent(**json.loads(_unb64(body)))
        except Exception as exc: raise ValueError("invalid gateway attestation") from exc
        if intent.expires_at <= int(self.clock()): raise ValueError("expired gateway attestation")
        return intent

class CoverageLedger:
    """Reconciles provider observations with signed gateway intent markers."""
    def __init__(self, attestor:GatewayAttestor, path=":memory:"):
        self.attestor=attestor
        self.db=sqlite3.connect(str(path),timeout=5,isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS coverage_events(provider TEXT, event_id TEXT, observation TEXT, event TEXT, PRIMARY KEY(provider,event_id));
            CREATE TABLE IF NOT EXISTS coverage_used(intent_id TEXT PRIMARY KEY);
        ''')
    @property
    def events(self):
        return [json.loads(r[0]) for r in self.db.execute('SELECT event FROM coverage_events ORDER BY rowid')]
    def close(self):
        self.db.close()
    def observe_provider_call(self, *, provider:str, event_id:str, tenant:str, tool:str,
                              action:str, resources:dict[str,str], attestation:str|None, agent:str="", arguments=None):
        observation=self.attestor.resource_digest(dict(tenant=tenant,tool=tool,action=action,resources=resources,attestation=attestation,agent=agent,arguments=arguments))
        status="BYPASSED"; intent_id=None; reason="provider call carried no gateway attestation"
        if attestation:
            try:
                intent=self.attestor.verify(attestation); intent_id=intent.intent_id
                matches=(intent.tenant==tenant and intent.tool==tool and intent.action==action and
                         intent.resource_digest==self.attestor.resource_digest(resources) and
                         bool(intent.provider) and intent.provider==provider and bool(agent) and intent.agent==agent and
                         intent.argument_digest==self.attestor.resource_digest(arguments))
                status="PROTECTED" if matches else "MISMATCH"
                reason="signed coordinates match" if matches else "provider coordinates differ from signed intent"
            except ValueError as exc:
                status="INVALID_ATTESTATION"; reason=str(exc)
        event={"provider":provider,"event_id":event_id,"tenant":tenant,"tool":tool,"action":action,
               "resources":dict(resources),"intent_id":intent_id,"coverage":status,"reason":reason}
        self.db.execute('BEGIN IMMEDIATE')
        try:
            prior=self.db.execute('SELECT observation,event FROM coverage_events WHERE provider=? AND event_id=?',(provider,event_id)).fetchone()
            if prior:
                if prior[0]!=observation: raise ValueError('provider event id reused with changed observation')
                self.db.commit(); return json.loads(prior[1])
            if status=='PROTECTED':
                inserted=self.db.execute('INSERT OR IGNORE INTO coverage_used VALUES(?)',(intent_id,)).rowcount
                if not inserted:
                    event['coverage']='REPLAYED'; event['reason']='intent already attributed to another provider event'
            self.db.execute('INSERT INTO coverage_events VALUES(?,?,?,?)',(provider,event_id,observation,json.dumps(event)))
            self.db.commit(); return event
        except Exception:
            self.db.rollback(); raise
    def report(self):
        counts={k:sum(e["coverage"]==k for e in self.events) for k in
                ("PROTECTED","BYPASSED","MISMATCH","INVALID_ATTESTATION","REPLAYED")}
        return {"counts":counts,"events":list(self.events),"complete":bool(self.events) and all(v==0 for k,v in counts.items() if k!='PROTECTED')}

