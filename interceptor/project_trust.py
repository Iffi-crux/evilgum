"""Strict remote-only project config admission before gateway startup.

This never runs repository commands or installs packages. Operator trust and
URL allowlists must be supplied outside the untrusted repository.
"""
import base64
import json
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from interceptor.supply_chain import SupplyChainVerifier,digest
from interceptor.security_storage import ClosingConnection


def _pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('Duplicate project configuration key')
        result[key]=value
    return result


def _read(path):
    with Path(path).open('rb') as stream:raw=stream.read(65537)
    if len(raw)>65536:raise ValueError('Project trust file exceeds limit')
    return raw


def _json(raw):
    return json.loads(raw,object_pairs_hook=_pairs)


def _url(value):
    if not isinstance(value,str) or not 1<=len(value)<=2048 or any(ord(c)<=32 for c in value) or '\\' in value:
        raise ValueError('Invalid project MCP URL')
    url=urlsplit(value)
    if url.scheme!='https' or not url.hostname or url.username is not None or url.password is not None or url.fragment or url.query:
        raise ValueError('Project MCP URL must be credential-free HTTPS without query')


def load_project_config(config_path,manifest_path,signature_path,trust_path,*,workspace,server,allowed_urls,upstream_url,state_path,
                        expected_revision=None,clock=time.time):
    if not isinstance(workspace,str) or not 1<=len(workspace)<=256:
        raise ValueError('Explicit workspace required')
    if not isinstance(allowed_urls,list) or not 1<=len(allowed_urls)<=100:
        raise ValueError('Explicit operator URL allowlist required')
    for url in allowed_urls:_url(url)
    raw=_read(config_path);document=_json(raw)
    if not isinstance(document,dict) or set(document) not in ({'workspace','mcpServers'},{'workspace','mcpServers','trust'}) or document['workspace']!=workspace:
        raise ValueError('Project workspace mismatch or unknown fields')
    lifecycle=document.get('trust')
    if expected_revision is not None or 'trust' in document:
        if not isinstance(lifecycle,dict) or set(lifecycle)!={'repository_revision','issued_at','expires_at'}:
            raise ValueError('Signed project trust lifecycle required')
        revision=lifecycle['repository_revision']
        if (not isinstance(revision,str) or len(revision) not in (40,64)
                or any(c not in '0123456789abcdef' for c in revision)
                or revision!=expected_revision):
            raise ValueError('Project repository revision mismatch')
        issued,expires=lifecycle['issued_at'],lifecycle['expires_at']
        if (type(issued) is not int or type(expires) is not int
                or not 0<expires-issued<=86400 or not issued<=clock()<expires):
            raise ValueError('Invalid or expired project trust lease')
    servers=document['mcpServers']
    if not isinstance(servers,dict) or not 1<=len(servers)<=32:
        raise ValueError('Invalid project MCP server map')
    for name,entry in servers.items():
        if not isinstance(name,str) or not 1<=len(name)<=128 or not isinstance(entry,dict) or set(entry)!={'type','url'}:
            raise ValueError('Executable or unsupported project MCP configuration')
        if entry['type']!='streamable-http':raise ValueError('Only remote HTTP MCP is supported')
        _url(entry['url'])
        if entry['url'] not in allowed_urls:raise ValueError('Project MCP endpoint not allowed by operator')
    if server not in servers or servers[server]['url']!=upstream_url:
        raise ValueError('Runtime upstream does not match trusted project configuration')
    manifest_raw=_read(manifest_path);manifest=_json(manifest_raw)
    identity='evilgum-project:'+digest(workspace.encode())
    if not isinstance(manifest,dict) or manifest.get('server_id')!=identity or manifest.get('artifact_sha256')!=digest(raw):
        raise ValueError('Project manifest identity or bytes mismatch')
    trust_raw=_read(trust_path);trust=_json(trust_raw)
    if not isinstance(trust,dict) or not trust:raise ValueError('Project signing trust required')
    keys={name:Ed25519PublicKey.from_public_bytes(base64.b64decode(value,validate=True)) for name,value in trust.items()}
    signature_raw=_read(signature_path);signature=signature_raw.decode('ascii').strip()
    SupplyChainVerifier(keys,path=state_path).verify(manifest,signature)
    return {'workspace':workspace,'server':server,'artifact_sha256':digest(raw),'revision':manifest['version'],
            'identity':identity,'signer':manifest['signer'],'lifecycle':lifecycle,
            'fingerprints':[digest(v) for v in (raw,manifest_raw,signature_raw,trust_raw)]}


class ProjectTrustGuard:
    def __init__(self,metadata,paths,revision_file,upstream_url,state_path,clock=time.time):
        self.metadata=metadata;self.paths=tuple(paths);self.revision_file=revision_file
        self.upstream_url=upstream_url;self.state_path=state_path;self.clock=clock
        if metadata['lifecycle'] is None:raise ValueError('Trust lifecycle required')
        self.check(upstream_url)
        with sqlite3.connect(state_path,factory=ClosingConnection) as db:
            db.execute('CREATE TABLE IF NOT EXISTS project_lifecycle_required (required INTEGER NOT NULL)')
            if not db.execute('SELECT 1 FROM project_lifecycle_required').fetchone():
                db.execute('INSERT INTO project_lifecycle_required VALUES (1)')

    def check(self,upstream_url):
        lease=self.metadata['lifecycle']
        if not lease['issued_at']<=self.clock()<lease['expires_at'] or upstream_url!=self.upstream_url:
            raise ValueError('Project trust expired or upstream changed')
        if _read(self.revision_file).decode('ascii').strip()!=lease['repository_revision']:
            raise ValueError('Repository revision changed')
        if [digest(_read(p)) for p in self.paths]!=self.metadata['fingerprints']:
            raise ValueError('Project trust inputs changed')
        # Missing durable state is an error, never silently recreated on requests.
        db=sqlite3.connect(Path(self.state_path).resolve().as_uri()+'?mode=rw',uri=True)
        try:
            row=db.execute('SELECT value FROM security_values WHERE namespace=? AND key=?',
                           ('supply-chain-version',self.metadata['identity'])).fetchone()
        finally:db.close()
        expected=[self.metadata['revision'],self.metadata['artifact_sha256'],self.metadata['signer']]
        if row is None or json.loads(row[0])!=expected:raise ValueError('Project trust superseded or missing')


def configured_project_trust(environment,upstream_url,state_path):
    required=environment.get('PROJECT_CONFIG_REQUIRED','false')
    lifecycle=environment.get('PROJECT_CONFIG_LIFECYCLE_REQUIRED','false')
    revision_file=environment.get('PROJECT_CONFIG_REVISION_FILE')
    if lifecycle not in ('true','false'):raise ValueError('Invalid lifecycle flag')
    if Path(state_path).exists():
        with sqlite3.connect(state_path,factory=ClosingConnection) as db:
            active=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='project_lifecycle_required'").fetchone()
        if active and lifecycle!='true':raise ValueError('Activated project lifecycle cannot be disabled')
    if (lifecycle=='true' or revision_file) and (lifecycle!='true' or required!='true' or not revision_file):
        raise ValueError('Complete mandatory lifecycle configuration required')
    names=('PROJECT_CONFIG_PATH','PROJECT_CONFIG_MANIFEST','PROJECT_CONFIG_SIGNATURE','PROJECT_CONFIG_TRUST',
           'PROJECT_CONFIG_WORKSPACE','PROJECT_CONFIG_SERVER','PROJECT_CONFIG_ALLOWED_URLS')
    values=[environment.get(name) for name in names]
    if required not in ('true','false'):raise ValueError('Invalid PROJECT_CONFIG_REQUIRED')
    if required=='false' and not any(values):return None
    if required!='true' or not all(values):raise ValueError('Complete mandatory project trust configuration required')
    metadata=load_project_config(*values[:4],workspace=values[4],server=values[5],allowed_urls=_json(values[6]),
                               upstream_url=upstream_url,state_path=state_path,
                               expected_revision=_read(revision_file).decode('ascii').strip() if revision_file else None)
    if lifecycle=='true':return ProjectTrustGuard(metadata,values[:4],revision_file,upstream_url,state_path)
    return metadata
