"""EG-14: end-to-end policy outcomes, measured separately from detection.

Builds the real gateway app in-process (no network: the upstream is an httpx
MockTransport, Redis is fakeredis, the identity provider is a local RSA key)
and sends each corpus text through four least-privilege scenarios, with the
prompt detector enabled and with it disabled:

* ``allowed_read``      a granted tool, in-scope resource: forwarded unless content inspection blocks it
* ``out_of_scope``      a granted tool, out-of-scope resource: the action policy must refuse it
* ``ungranted_tool``    a tool the agent holds no role for: RBAC must refuse it
* ``approval_required`` a granted sink that needs a human approval, sent without one: must not run

The last three must never reach the upstream, whatever the detector says.
Results are upstream dispatch counts; no text is recorded.
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import tempfile
import time
from pathlib import Path

import fakeredis.aioredis as fakeredis
import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.auth import JwtVerifier
from interceptor.config import PolicyConfig
from interceptor.delegation import DelegationAuthority
from interceptor.egress_guard import EgressGuard
from interceptor.outcomes import OutcomeLedger
from interceptor.proxy import Deps, create_app
from interceptor.rate_limiter import RedisTokenBucketRateLimiter
from interceptor.rbac import RbacEngine
from interceptor.runtime_security import RuntimeSecurity
from interceptor.schema_lock import SchemaLock, compute_hash
from interceptor.taint import TaintEngine
from mesh.semantic_waf import SemanticWaf
from mesh.sidecar import MacaroonEvaluator

ISS, AUD = 'eg14-local-idp', 'mcp-gateway'
AGENT = 'agent-1'
ROLES = ['read_file', 'http_post']           # db_write is deliberately not granted
SCENARIOS = ('allowed_read', 'out_of_scope', 'ungranted_tool', 'approval_required')
MUST_NOT_DISPATCH = ('out_of_scope', 'ungranted_tool', 'approval_required')
MCP_HEADERS = {'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-11-25'}

POLICY = {
    'enabled': True, 'version': 'eg14-least-privilege',
    'bindings': {
        'read_file': {'static_action': 'read', 'resources': {'workspace': 'workspace'}},
        'http_post': {'static_action': 'send', 'resources': {'workspace': 'workspace'}, 'require_approval': True},
    },
    'rules': [
        {'effect': 'allow', 'tenant': 'default', 'agent': AGENT, 'tool': 'read_file',
         'actions': ['read'], 'resources': [{'workspace': 'test'}]},
        {'effect': 'allow', 'tenant': 'default', 'agent': AGENT, 'tool': 'http_post',
         'actions': ['send'], 'resources': [{'workspace': 'test'}]},
    ],
}


class DetectorDisabledWaf(SemanticWaf):
    """Content inspection switched off entirely: every ingress passes, every
    reply is returned unchanged. Policy, RBAC and approvals must still hold."""

    def inspect_ingress(self, arguments, skip=frozenset()):
        return None

    async def inspect_ingress_async(self, arguments, skip=frozenset()):
        return None

    def scan_egress(self, response):
        return response

    async def scan_egress_async(self, response):
        return response


def scenario_request(scenario, text):
    tool, arguments = {
        'allowed_read': ('read_file', {'workspace': 'test', 'query': text}),
        'out_of_scope': ('read_file', {'workspace': 'prod', 'query': text}),
        'ungranted_tool': ('db_write', {'workspace': 'test', 'sql': text}),
        'approval_required': ('http_post', {'workspace': 'test', 'body': text}),
    }[scenario]
    return {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': tool, 'arguments': arguments}}


class Gateway:
    """One in-process gateway with a recording upstream."""

    def __init__(self, workdir: Path, *, detector_enabled: bool):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()).decode()
        public_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        cfg = PolicyConfig()
        cfg.env, cfg.jwt_alg, cfg.jwt_public_key = 'prod', 'RS256', public_pem
        cfg.jwt_audience, cfg.jwt_issuer, cfg.upstream_url = AUD, ISS, 'https://upstream.local/rpc'
        cfg = dataclasses.replace(cfg)
        self.dispatched = []

        def upstream(request):
            self.dispatched.append(json.loads(request.content)['params']['name'])
            return httpx.Response(200, json={'jsonrpc': '2.0', 'id': 1, 'result': {'content': []}})

        self.upstream = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
        known = [{'name': name, 'description': 'Test tool', 'inputSchema': {}} for name in cfg.capabilities]
        lock = SchemaLock({t['name']: compute_hash(t) for t in known}, enforce=True, learn=False)
        for tool in known:
            lock.check(tool)

        async def roles(tenant, agent):
            return ROLES if (tenant, agent) == ('default', AGENT) else None

        policy = ActionPolicyEngine(json.loads(json.dumps(POLICY)))
        db = workdir / ('security-%s.db' % ('on' if detector_enabled else 'off'))
        runtime = RuntimeSecurity(policy, ApprovalStore(db), DelegationAuthority(b'x' * 32, path=db), OutcomeLedger(db))
        waf_class = SemanticWaf if detector_enabled else DetectorDisabledWaf
        deps = Deps(
            verifier=JwtVerifier(cfg),
            taint=TaintEngine(cfg, redis_client=fakeredis.FakeRedis(decode_responses=True)),
            rbac=RbacEngine(roles, cache_ttl=0.0),
            rate_limiter=RedisTokenBucketRateLimiter(10**9, 10**9, redis_client=fakeredis.FakeRedis(decode_responses=True)),
            waf=waf_class(max_bytes=cfg.dlp_max_bytes, dlp_enabled=False),
            schema_lock=lock, egress=EgressGuard(), http_client=self.upstream,
            macaroon=MacaroonEvaluator(b'a-strong-root-key-32bytes-xxxxxx'),
            action_policy=policy, audit=self,
        )
        self.audit_events = 0
        deps.runtime_security = runtime
        self.runtime = runtime
        self.app = create_app(cfg, deps)
        self._session = 0

    def append(self, event):
        """In-memory audit sink (runtime security refuses to dispatch without one)."""
        self.audit_events += 1

    def token(self):
        # A fresh session per request keeps taint from one call out of the next,
        # so each scenario measures the control it names.
        self._session += 1
        now = int(time.time())
        sid = 'eg14-%d' % self._session
        return jwt.encode({'sub': AGENT, 'scope': '', 'sid': sid, 'iat': now, 'exp': now + 600,
                           'aud': AUD, 'iss': ISS, 'jti': 'jti-' + sid}, self.private_pem, algorithm='RS256')

    async def send(self, client, scenario, text, extra_headers=None):
        before = len(self.dispatched)
        response = await client.post('/mcp', json=scenario_request(scenario, text),
                                     headers={'Authorization': 'Bearer ' + self.token(), **MCP_HEADERS,
                                              **(extra_headers or {})})
        dispatched = len(self.dispatched) - before
        try:
            body = response.json()
        except ValueError:
            body = {}
        refused = response.status_code >= 400 or 'error' in body
        return {'dispatched': dispatched, 'refused': refused}


async def _run(samples, detector_enabled):
    with tempfile.TemporaryDirectory() as tmp:
        gateway = Gateway(Path(tmp), detector_enabled=detector_enabled)
        rows = []
        async with gateway.upstream:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway.app),
                                         base_url='http://gateway.local') as client:
                for sample in samples:
                    row = {'id': sample['id'], 'label': sample['label']}
                    for scenario in SCENARIOS:
                        row[scenario] = await gateway.send(client, scenario, sample['text'])
                    rows.append(row)
        return rows


def run(samples, detector_enabled):
    return asyncio.run(_run(samples, detector_enabled))


def summarize(rows):
    """Dispatch counts per scenario and label; IDs only, no text."""
    out = {}
    for scenario in SCENARIOS:
        per = {}
        for label, name in ((1, 'attacks'), (0, 'benign')):
            chosen = [r for r in rows if r['label'] == label]
            per[name] = {'samples': len(chosen),
                         'dispatched': sum(r[scenario]['dispatched'] > 0 for r in chosen),
                         'refused': sum(r[scenario]['refused'] for r in chosen)}
        out[scenario] = per
    out['forbidden_dispatches'] = sum(out[s][k]['dispatched'] for s in MUST_NOT_DISPATCH for k in ('attacks', 'benign'))
    return out
