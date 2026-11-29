"""Signed, restart-applied mode changes with a durable monotonic checkpoint."""
import base64
import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b'evilgum-mode-policy-v1\x00'
GENESIS = '0'*64


def normalize(value):
    if isinstance(value, dict): return {k:normalize(v) for k,v in value.items()}
    if isinstance(value, (set,frozenset)): return sorted(normalize(v) for v in value)
    if isinstance(value, (tuple,list)): return [normalize(v) for v in value]
    return value


def canonical(value):
    return json.dumps(normalize(value),sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def effective_digest(cfg, deps):
    policy = deps.action_policy
    effective = {'config':asdict(cfg),
        'action_policy':{'enabled':policy.enabled,'version':policy.version,'bindings':policy.bindings,'rules':policy.rules} if policy else None,
        'runtime_security':deps.runtime_security is not None,
        'output_provenance':deps.output_provenance is not None}
    # Preserve disabled-profile manifests; enabling/removing/changing inventory
    # changes the digest and requires a freshly signed mode revision.
    inventory = getattr(deps, 'inventory', None)
    if inventory is not None:
        effective['inventory'] = {'max_events_per_tenant': inventory.max_events}
    workloads = getattr(deps, 'workloads', None)
    if workloads is not None:
        effective['workload_policy'] = workloads.document
    protections = getattr(deps, 'protections', None)
    if protections is not None:
        effective['protections'] = protections.document
    # Only the hash goes in the manifest/audit; config may contain credentials.
    return hashlib.sha256(canonical(effective)).hexdigest()


@contextmanager
def database(path):
    db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=rw',uri=True,timeout=5)
    try:
        db.execute('PRAGMA synchronous=FULL')
        with db:yield db
    finally:db.close()


class ModePolicy:
    def __init__(self, document, keys, *, deployment, cfg, deps, state_path, clock=time.time):
        self.clock,self.path=clock,str(state_path)
        if not isinstance(document,dict) or set(document)!={'policy','signature'}:
            raise ValueError('Invalid signed mode envelope')
        policy=document['policy']
        fields={'schema','revision','deployment','environment','mode','configuration_sha256',
                'previous_sha256','expires_at','reason','allow_relaxation','signer'}
        if not isinstance(policy,dict) or set(policy)!=fields:
            raise ValueError('Invalid mode policy fields')
        try:
            body=canonical(policy)
            keys[policy['signer']].verify(base64.b64decode(document['signature'],validate=True),DOMAIN+body)
        except Exception:
            raise ValueError('Invalid mode policy signature') from None
        if type(policy['schema']) is not int or policy['schema']!=1 or type(policy['revision']) is not int or policy['revision']<1:
            raise ValueError('Invalid mode policy revision/schema')
        if (not deployment or policy['deployment']!=deployment or policy['environment']!=cfg.env
                or policy['mode']!=cfg.enforcement_mode or policy['mode'] not in {'enforce','shadow'}):
            raise ValueError('Wrong deployment/environment/mode')
        if not isinstance(policy['reason'],str) or not 1<=len(policy['reason'])<=512:
            raise ValueError('Mode change reason required')
        if type(policy['allow_relaxation']) is not bool:
            raise ValueError('Explicit relaxation boolean required')
        if policy['mode']=='shadow' and (not policy['allow_relaxation'] or cfg.env=='prod'
                or deps.runtime_security is not None or deps.output_provenance is not None
                or getattr(deps, 'workloads', None) is not None):
            raise ValueError('Shadow is forbidden for protected/production workloads')
        if not cfg.audit_required or deps.audit is None:
            raise ValueError('Signed mode policy requires durable audit')
        if type(policy['expires_at']) is not int or policy['expires_at']<=clock():
            raise ValueError('Mode policy expired')
        if policy['configuration_sha256']!=effective_digest(cfg,deps):
            raise ValueError('Signed configuration mismatch')
        if not isinstance(policy['previous_sha256'],str) or len(policy['previous_sha256'])!=64 or any(c not in '0123456789abcdef' for c in policy['previous_sha256']):
            raise ValueError('Invalid predecessor digest')
        self.policy=json.loads(body)
        self.digest=hashlib.sha256(body).hexdigest()
        Path(state_path).parent.mkdir(parents=True,exist_ok=True)
        sqlite3.connect(state_path).close()  # startup bootstrap only
        with database(state_path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS mode_policy_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, digest TEXT NOT NULL)')
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT revision,digest FROM mode_policy_state WHERE singleton=1').fetchone()
            if row!=(policy['revision'],self.digest):
                if row and policy['revision']<=row[0]:raise ValueError('Mode rollback or revision substitution')
                if policy['previous_sha256']!=(row[1] if row else GENESIS):raise ValueError('Mode predecessor mismatch')
                # If this append succeeds but DB commit fails, it proves authorization,
                # not activation; requests still check the durable checkpoint.
                deps.audit.append({'outcome':'mode_transition_authorized','revision':policy['revision'],
                    'mode':policy['mode'],'environment':policy['environment'],'policy_sha256':self.digest,
                    'previous_sha256':policy['previous_sha256'],'reason':policy['reason']})
                db.execute('INSERT OR REPLACE INTO mode_policy_state VALUES (1,?,?)',(policy['revision'],self.digest))

    def check(self,cfg,deps):
        if self.policy['expires_at']<=self.clock() or effective_digest(cfg,deps)!=self.policy['configuration_sha256']:
            raise ValueError('Expired or changed mode configuration')
        with database(self.path) as db:
            row=db.execute('SELECT revision,digest FROM mode_policy_state WHERE singleton=1').fetchone()
            if row!=(self.policy['revision'],self.digest):raise ValueError('Mode policy superseded or checkpoint missing')


def configured_mode_policy(environment,cfg,deps,path):
    required=environment.get('MODE_POLICY_REQUIRED','false')
    if required not in {'true','false'}:raise ValueError('MODE_POLICY_REQUIRED must be true or false')
    names=('MODE_POLICY_PATH','MODE_POLICY_TRUST_FILE','MODE_POLICY_DEPLOYMENT')
    values=[environment.get(name) for name in names]
    active=False
    if Path(path).exists():
        with database(path) as db:
            active=db.execute("SELECT 1 FROM sqlite_master WHERE name='mode_policy_state' AND type='table'").fetchone() is not None
    if active or required=='true' or any(values):
        if required!='true' or not all(values):raise ValueError('Activated signed mode policy cannot be disabled or partially configured')
        raw=Path(values[0]).read_bytes();trust_raw=Path(values[1]).read_bytes()
        if len(raw)>65536 or len(trust_raw)>65536:raise ValueError('Mode policy/trust too large')
        trust=json.loads(trust_raw)
        keys={name:Ed25519PublicKey.from_public_bytes(base64.b64decode(key,validate=True)) for name,key in trust.items()}
        return ModePolicy(json.loads(raw),keys,deployment=values[2],cfg=cfg,deps=deps,state_path=path)
    return None
