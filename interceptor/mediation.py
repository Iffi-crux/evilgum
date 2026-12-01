"""Gateway-only signing and adapter-side verification before supported effects.

The verifier has no signing key. Provider credentials must remain adapter-only;
this protocol cannot stop someone who independently possesses those credentials.
"""
from __future__ import annotations
import base64
import json
import re
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from interceptor.coverage import GatewayAttestor, GatewayIntent

DOMAIN = b'evilgum-mediation-v1\x00'
MAX_TOKEN = 8192


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def decode(text):
    if not isinstance(text, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', text):
        raise ValueError('invalid encoding')
    raw = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    if encode(raw) != text:
        raise ValueError('noncanonical encoding')
    return raw


def validate_intent(intent, now):
    for name in ('intent_id','tenant','agent','tool','action','provider','policy_version'):
        value = getattr(intent, name)
        if not isinstance(value, str) or not 1 <= len(value) <= 512 or any(ord(c)<32 for c in value):
            raise ValueError('invalid intent coordinate')
    for name in ('argument_digest','resource_digest'):
        if not isinstance(getattr(intent,name),str) or not re.fullmatch(r'[a-f0-9]{64}',getattr(intent,name)):
            raise ValueError('invalid intent digest')
    if (type(intent.issued_at) is not int or type(intent.expires_at) is not int
            or not 1 <= intent.expires_at-intent.issued_at <= 60
            or intent.issued_at > now or intent.expires_at <= now):
        raise ValueError('expired, future or overlong intent')


class GatewayIntentSigner:
    resource_digest = staticmethod(GatewayAttestor.resource_digest)

    def __init__(self, private_key, key_id, *, ttl_seconds=60, clock=time.time):
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError('Ed25519 private key required')
        if not isinstance(key_id,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',key_id):
            raise ValueError('invalid mediation key ID')
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 60:
            raise ValueError('invalid mediation lifetime')
        self.private_key, self.key_id, self.ttl, self.clock = private_key, key_id, ttl_seconds, clock

    def issue(self, tenant, agent, tool, action, resources, policy_version, *, provider='', arguments=None, intent_id=None):
        now = int(self.clock())
        intent = GatewayIntent(intent_id or str(uuid.uuid4()), tenant, agent, tool, action,
            self.resource_digest(resources), policy_version, now, now+self.ttl,
            provider, self.resource_digest(arguments))
        validate_intent(intent,now)
        body = canonical({'version':1, 'key_id':self.key_id, 'intent':asdict(intent)})
        token = encode(body)+'.'+encode(self.private_key.sign(DOMAIN+body))
        if len(token)>MAX_TOKEN:
            raise ValueError('intent too large')
        return token


def configured_signer(environment, legacy_factory):
    required=environment.get('MANDATORY_MEDIATION_REQUIRED','false')
    if required not in {'true','false'}:
        raise ValueError('MANDATORY_MEDIATION_REQUIRED must be true or false')
    path=environment.get('GATEWAY_MEDIATION_PRIVATE_KEY_FILE')
    kid=environment.get('GATEWAY_MEDIATION_KEY_ID')
    if bool(path)!=bool(kid) or (required=='true' and not path):
        raise ValueError('gateway mediation private key and key ID required')
    if path:
        return GatewayIntentSigner(Ed25519PrivateKey.from_private_bytes(Path(path).read_bytes()),kid)
    return legacy_factory()


class GatewayIntentVerifier:
    resource_digest = staticmethod(GatewayAttestor.resource_digest)

    def __init__(self, keys, tenants, *, clock=time.time):
        if (not isinstance(keys,dict) or not keys or set(keys)!=set(tenants)
                or any(not isinstance(k,Ed25519PublicKey) for k in keys.values())
                or any(not isinstance(v,(list,tuple,set,frozenset)) or not v
                    or any(not isinstance(t,str) or not t or t=='*' for t in v) for v in tenants.values())):
            raise ValueError('explicit gateway public keys and tenant scopes required')
        self.keys, self.tenants, self.clock = dict(keys), {k:frozenset(v) for k,v in tenants.items()}, clock

    @classmethod
    def from_file(cls,path):
        raw=Path(path).read_bytes()
        if len(raw)>65536:
            raise ValueError('trust configuration too large')
        data=json.loads(raw)
        if set(data)!={'version','keys'} or type(data['version']) is not int or data['version']!=1:
            raise ValueError('unsupported trust configuration')
        keys,tenants={},{}
        for kid,record in data['keys'].items():
            if set(record)!={'public_key','tenants'}:
                raise ValueError('invalid trust record')
            keys[kid]=Ed25519PublicKey.from_public_bytes(base64.b64decode(record['public_key'],validate=True))
            tenants[kid]=record['tenants']
        return cls(keys,tenants)

    def verify(self,token):
        try:
            if not isinstance(token,str) or not 1<=len(token)<=MAX_TOKEN:
                raise ValueError('invalid token size')
            body_text,signature_text=token.split('.')
            body,signature=decode(body_text),decode(signature_text)
            data=json.loads(body)
            if canonical(data)!=body or set(data)!={'version','key_id','intent'}:
                raise ValueError('noncanonical or unknown fields')
            if type(data['version']) is not int or data['version']!=1:
                raise ValueError('unsupported version')
            self.keys[data['key_id']].verify(signature,DOMAIN+body)
            intent=GatewayIntent(**data['intent'])
            validate_intent(intent,int(self.clock()))
            if intent.tenant not in self.tenants[data['key_id']]:
                raise ValueError('tenant outside signer scope')
            return intent
        except Exception:
            raise ValueError('invalid gateway mediation proof') from None


class MediationBoundary:
    """Reserve a one-use proof durably BEFORE invoking the provider.

    A timeout or crash after reservation burns the proof; retry requires a new
    authorized intent and reconciliation. No automatic second write is allowed.
    """
    def __init__(self, verifier, ledger, provider, policy_versions):
        if not isinstance(verifier,GatewayIntentVerifier) or ledger.attestor is not verifier:
            raise ValueError('adapter requires a public-key-only verifier')
        if (not isinstance(provider,str) or not provider or
                not isinstance(policy_versions,(set,list,tuple,frozenset)) or not policy_versions
                or any(not isinstance(v,str) or not v or v=='*' for v in policy_versions)):
            raise ValueError('explicit provider and accepted policy versions required')
        self.verifier,self.ledger,self.provider=verifier,ledger,provider
        self.policy_versions=frozenset(policy_versions)

    def reserve(self,token,tool,action,resources,arguments):
        intent=self.verifier.verify(token)
        if intent.provider!=self.provider or intent.policy_version not in self.policy_versions:
            raise ValueError('provider or policy mismatch')
        event=self.ledger.observe_provider_call(provider=self.provider,event_id=str(uuid.uuid4()),
            tenant=intent.tenant,agent=intent.agent,tool=tool,action=action,resources=resources,
            arguments=arguments,attestation=token)
        if event['coverage']!='PROTECTED':
            raise ValueError('unmediated or replayed request')
        return intent,event
