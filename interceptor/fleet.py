"""Fleet coordination primitives and signed recovery evidence."""
from __future__ import annotations
import hashlib, hmac, json, threading, time

class InMemoryFleetState:
    """Deterministic local reference backend. Production adapters must provide
    equivalent atomic operations through shared transactional storage."""
    def __init__(self): self.lock=threading.RLock(); self.epochs={}; self.fences={}; self.releases={}
    def revoke(self,tenant,subject):
        with self.lock:
            key=(tenant,subject); self.epochs[key]=self.epochs.get(key,0)+1; return self.epochs[key]
    def epoch(self,tenant,subject):
        with self.lock: return self.epochs.get((tenant,subject),0)
    def acquire_fence(self,resource):
        with self.lock: self.fences[resource]=self.fences.get(resource,0)+1; return self.fences[resource]
    def fence_current(self,resource,token):
        with self.lock: return self.fences.get(resource,0)==token
    def accept_release(self,component,version):
        with self.lock:
            prior=self.releases.get(component,0)
            if version<prior: return False
            self.releases[component]=version; return True

class RedisFleetState:
    """Atomic shared-state adapter for a supplied synchronous Redis client."""
    _INCR="return redis.call('INCR',KEYS[1])"
    def __init__(self,client,prefix='evilgum:fleet'): self.client=client; self.prefix=prefix
    def _rev_key(self,tenant,subject):
        return self.prefix+':rev:'+hashlib.sha256(json.dumps([tenant,subject],separators=(',',':')).encode()).hexdigest()
    def revoke(self,tenant,subject): return int(self.client.eval(self._INCR,1,self._rev_key(tenant,subject)))
    def epoch(self,tenant,subject): return int(self.client.get(self._rev_key(tenant,subject)) or 0)
    def acquire_fence(self,resource): return int(self.client.eval(self._INCR,1,f'{self.prefix}:fence:{resource}'))
    def fence_current(self,resource,token): return int(self.client.get(f'{self.prefix}:fence:{resource}') or 0)==token

class AuditCheckpointSigner:
    def __init__(self,key:bytes):
        if len(key)<32: raise ValueError('checkpoint key must be at least 32 bytes')
        self.key=key
    def sign(self,sequence,head_hash,timestamp):
        body=json.dumps({'sequence':sequence,'head_hash':head_hash,'timestamp':timestamp},sort_keys=True,separators=(',',':'))
        return {'body':body,'signature':hmac.new(self.key,body.encode(),hashlib.sha256).hexdigest()}
    def verify(self,checkpoint):
        expected=hmac.new(self.key,checkpoint['body'].encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected,checkpoint['signature']): raise ValueError('checkpoint signature invalid')
        return json.loads(checkpoint['body'])

def backup_manifest(files:dict[str,bytes]):
    return {name:hashlib.sha256(content).hexdigest() for name,content in sorted(files.items())}
def verify_backup(files,manifest):
    if backup_manifest(files)!=manifest: raise ValueError('backup manifest mismatch')
    return True

