"""Exact workload bindings layered over authenticated identities and action policy."""
import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from interceptor.mode_policy import canonical

TABLES = {'workload_profile', 'workload_epochs'}


class WorkloadDenied(ValueError):
    pass


def coordinate(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 256
            or value != value.strip() or any(ord(c) < 32 for c in value)
            or any(c in value for c in '*?[]')):
        raise ValueError('Workload coordinates must be bounded exact values')
    return value


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def validate(document):
    if (not isinstance(document, dict)
            or set(document) != {'schema', 'revision', 'max_token_lifetime_seconds', 'workloads'}
            or type(document['schema']) is not int or document['schema'] != 1
            or type(document['revision']) is not int or document['revision'] < 1
            or type(document['max_token_lifetime_seconds']) is not int
            or not 1 <= document['max_token_lifetime_seconds'] <= 3600
            or not isinstance(document['workloads'], list) or len(document['workloads']) > 10000):
        raise ValueError('Invalid workload policy')
    subjects, workloads = set(), set()
    for item in document['workloads']:
        if not isinstance(item, dict) or set(item) != {'tenant', 'agent', 'workload', 'role', 'epoch', 'grants'}:
            raise ValueError('Invalid workload binding')
        for key in ('tenant', 'agent', 'workload', 'role'):
            coordinate(item[key])
        if type(item['epoch']) is not int or not 1 <= item['epoch'] < 2**63:
            raise ValueError('Invalid credential epoch')
        subject, workload = (item['tenant'], item['agent']), (item['tenant'], item['workload'])
        if subject in subjects or workload in workloads:
            raise ValueError('Workloads require distinct tenant-scoped subjects and workload IDs')
        subjects.add(subject); workloads.add(workload)
        if not isinstance(item['grants'], list) or not 1 <= len(item['grants']) <= 128:
            raise ValueError('Explicit workload grants required')
        seen = set()
        for grant in item['grants']:
            if not isinstance(grant, dict) or set(grant) != {'tool', 'action', 'resources'}:
                raise ValueError('Invalid workload grant')
            coordinate(grant['tool']); coordinate(grant['action'])
            if not isinstance(grant['resources'], dict) or not 1 <= len(grant['resources']) <= 32:
                raise ValueError('Exact resource coordinates required')
            for name, value in grant['resources'].items():
                coordinate(name); coordinate(value)
            key = digest(grant)
            if key in seen: raise ValueError('Duplicate workload grant')
            seen.add(key)


class WorkloadPolicy:
    def __init__(self, document, path, audit, *, clock=time.time):
        validate(document)
        self.document = json.loads(canonical(document))
        self.digest = digest(self.document)
        self.path = str(path)
        self.clock = clock
        self.bindings = {(x['tenant'], x['agent']): x for x in self.document['workloads']}
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        sqlite3.connect(path).close()
        with self.database() as db:
            db.execute('BEGIN IMMEDIATE')
            present = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if present & TABLES and not TABLES <= present:
                raise RuntimeError('Incomplete workload policy state')
            existing = TABLES <= present
            db.execute('CREATE TABLE IF NOT EXISTS workload_profile (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, digest TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS workload_epochs (tenant TEXT, agent TEXT, epoch INTEGER NOT NULL, binding_digest TEXT NOT NULL, active INTEGER NOT NULL, PRIMARY KEY(tenant,agent))')
            row = db.execute('SELECT revision,digest FROM workload_profile WHERE singleton=1').fetchone()
            if existing and row is None: raise RuntimeError('Workload checkpoint missing')
            target = (document['revision'], self.digest)
            if row == target:
                self._check(db)
                return
            if row and document['revision'] <= row[0]:
                raise ValueError('Workload revision rollback or substitution')
            for (tenant, agent), binding in self.bindings.items():
                binding_digest = self.binding_digest(binding)
                old = db.execute('SELECT epoch,binding_digest,active FROM workload_epochs WHERE tenant=? AND agent=?', (tenant, agent)).fetchone()
                if old and (binding['epoch'] < old[0] or (
                        (not old[2] or old[1] != binding_digest) and binding['epoch'] <= old[0])):
                    raise ValueError('Changed/re-enrolled workload requires a higher credential epoch')
            # Audit proves authorization to activate; durable checkpoint proves activation.
            audit.append({'outcome': 'workload_policy_activation', 'revision': document['revision'],
                          'policy_sha256': self.digest})
            db.execute('UPDATE workload_epochs SET active=0')
            for (tenant, agent), binding in self.bindings.items():
                db.execute('INSERT OR REPLACE INTO workload_epochs VALUES (?,?,?,?,1)',
                    (tenant, agent, binding['epoch'], self.binding_digest(binding)))
            db.execute('INSERT OR REPLACE INTO workload_profile VALUES (1,?,?)', target)

    @contextmanager
    def database(self):
        db = sqlite3.connect(Path(self.path).resolve().as_uri() + '?mode=rw', uri=True, timeout=5)
        try:
            db.execute('PRAGMA synchronous=FULL')
            with db: yield db
        finally:
            db.close()

    def _check(self, db):
        if digest(self.document) != self.digest or self.bindings != {
                (x['tenant'], x['agent']): x for x in self.document['workloads']}:
            raise RuntimeError('Workload configuration drift')
        if db.execute('SELECT revision,digest FROM workload_profile WHERE singleton=1').fetchone() != (
                self.document['revision'], self.digest):
            raise RuntimeError('Stale or missing workload checkpoint')
        db.execute('SELECT 1 FROM workload_epochs LIMIT 0')

    def check(self):
        with self.database() as db: self._check(db)

    def binding_digest(self, binding):
        return digest({'binding': {k: v for k, v in binding.items() if k != 'epoch'},
                       'max_token_lifetime_seconds': self.document['max_token_lifetime_seconds']})

    def registered(self, principal):
        with self.database() as db:
            self._check(db)
            return db.execute('SELECT 1 FROM workload_epochs WHERE tenant=? AND agent=?',
                (principal.tenant_id, principal.agent_id)).fetchone() is not None

    def authenticate(self, principal):
        with self.database() as db:
            self._check(db)
            binding = self.bindings.get((principal.tenant_id, principal.agent_id))
            if (binding is None or principal.workload_id != binding['workload']
                    or principal.workload_epoch != binding['epoch']):
                raise WorkloadDenied('Workload identity binding denied')
            row = db.execute('SELECT epoch,binding_digest,active FROM workload_epochs WHERE tenant=? AND agent=?',
                (principal.tenant_id, principal.agent_id)).fetchone()
            expected = (binding['epoch'], self.binding_digest(binding), 1)
            if row != expected: raise RuntimeError('Workload assignment state missing or changed')
        if (not principal.token_id or type(principal.issued_at) is not int
                or type(principal.expires_at) is not int
                or not principal.issued_at <= self.clock() < principal.expires_at
                or not 0 < principal.expires_at - principal.issued_at <= self.document['max_token_lifetime_seconds']):
            raise WorkloadDenied('Short-lived, individually identified workload token required')
        return binding

    def authorize(self, principal, tool, decision):
        binding = self.authenticate(principal)
        if not decision.allowed or not any(grant == {
                'tool': tool, 'action': decision.action, 'resources': dict(decision.resources)}
                for grant in binding['grants']):
            raise WorkloadDenied('Exact workload grant denied')
        return binding

    def tools(self, principal):
        return {g['tool'] for g in self.authenticate(principal)['grants']}


def configured_workloads(environment, path, audit):
    required = environment.get('WORKLOAD_POLICY_REQUIRED', 'false')
    if required not in {'true', 'false'}: raise ValueError('WORKLOAD_POLICY_REQUIRED must be true or false')
    active = False
    if Path(path).exists():
        with sqlite3.connect(path) as db:
            active = bool({r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")} & TABLES)
    if active and required != 'true': raise ValueError('Activated workload policy cannot be disabled')
    if required == 'false': return None
    location = environment.get('WORKLOAD_POLICY_PATH')
    if not location: raise ValueError('WORKLOAD_POLICY_PATH required')
    if Path(location).stat().st_size > 4 * 1024 * 1024: raise ValueError('Workload policy too large')
    return WorkloadPolicy(json.loads(Path(location).read_text(encoding='utf-8')), path, audit)
