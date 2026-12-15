"""Durable, conservative tool-output lineage on the gateway dispatch boundary."""
import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


class OutputSinkDenied(ValueError):
    pass


class OutputProvenance:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        sqlite3.connect(path).close()  # bootstrap; request methods use mode=rw
        with self.connect() as db:
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            expected={'output_profile','output_observations'}
            if tables & expected and not expected <= tables:
                raise RuntimeError('Incomplete output state; restore a verified backup')
            if expected <= tables and db.execute('SELECT singleton FROM output_profile').fetchall()!=[(1,)]:
                raise RuntimeError('Output profile checkpoint missing')
            db.execute('CREATE TABLE IF NOT EXISTS output_profile (singleton INTEGER PRIMARY KEY CHECK(singleton=1))')
            db.execute('INSERT OR IGNORE INTO output_profile VALUES (1)')
            db.execute('''CREATE TABLE IF NOT EXISTS output_observations (
                id TEXT PRIMARY KEY, scope TEXT NOT NULL, tenant TEXT NOT NULL,
                agent TEXT NOT NULL, tool TEXT NOT NULL, provider_digest TEXT NOT NULL,
                request_digest TEXT NOT NULL, state TEXT NOT NULL,
                response_digest TEXT)''')
            db.execute('CREATE INDEX IF NOT EXISTS output_scope ON output_observations(scope)')

    @contextmanager
    def connect(self):
        # Never create missing replay/taint state while handling a request.
        db = sqlite3.connect(Path(self.path).resolve().as_uri()+'?mode=rw', uri=True, timeout=5) if Path(self.path).exists() else None
        if db is None:
            raise RuntimeError('Output provenance database missing')
        try:
            db.execute('PRAGMA synchronous=FULL')
            with db:
                yield db
        finally:
            db.close()

    def reserve(self, principal, request, provider, *, is_sink):
        event_id = str(uuid.uuid4())
        # Delegated agents sharing a trusted session must share its taint.
        scope = digest([principal.tenant_id, principal.session_id])
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT singleton FROM output_profile').fetchall() != [(1,)]:
                raise RuntimeError('Output profile state missing')
            if is_sink and db.execute('SELECT 1 FROM output_observations WHERE scope=? LIMIT 1', (scope,)).fetchone():
                raise OutputSinkDenied('Untrusted output cannot authorize a sink')
            db.execute('INSERT INTO output_observations VALUES (?,?,?,?,?,?,?,?,NULL)',
                (event_id, scope, principal.tenant_id, principal.agent_id,
                 request['params']['name'], digest(provider), digest(request), 'PENDING'))
        return event_id

    def finish(self, event_id, request, response):
        if (not isinstance(response, dict) or response.get('jsonrpc') != '2.0'
                or type(response.get('id')) is not type(request.get('id'))
                or response.get('id') != request.get('id')
                or ('result' in response) == ('error' in response)):
            raise ValueError('Uncorrelated tool response')
        response_hash = digest(response)
        with self.connect() as db:
            changed = db.execute('''UPDATE output_observations SET state='UNTRUSTED', response_digest=?
                WHERE id=? AND state='PENDING' AND request_digest=?''',
                (response_hash, event_id, digest(request))).rowcount
            if changed != 1:
                raise ValueError('Output observation missing or already completed')
        return {'observation_id': event_id, 'trust': 'untrusted-tool-output',
                'response_sha256': response_hash, 'digest_scope': 'upstream-jsonrpc-before-redaction'}


def configured_output_provenance(environment, path):
    required = environment.get('OUTPUT_PROVENANCE_REQUIRED', 'false')
    if required not in {'true', 'false'}:
        raise ValueError('OUTPUT_PROVENANCE_REQUIRED must be true or false')
    active = False
    if Path(path).exists():
        with sqlite3.connect(path) as db:
            active = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='output_profile'").fetchone() is not None
    if active and required != 'true':
        raise ValueError('Activated output provenance cannot be silently disabled')
    if required == 'true':
        # Bootstrap only here, never in reserve/finish.
        if not Path(path).exists():
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            sqlite3.connect(path).close()
        return OutputProvenance(path)
    return None
