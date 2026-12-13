"""Real KMS providers (AWS through a fake boto3 session, Vault through a mock transport) and envelope sealing."""
import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from interceptor import kms
from interceptor.kms import (AWSKMSProvider, EnvelopeSealer, HashiCorpVaultProvider, KMSClient, KMSError,
                             LocalKeyWrapper)


class FakeAwsError(Exception):
    def __init__(self, code):
        self.response = {'Error': {'Code': code}}


class FakeSession:
    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.wrapped = {}

    def client(self, service, region_name=None):
        session = self

        class Client:
            def get_secret_value(self, SecretId):
                if SecretId == 'missing':
                    raise FakeAwsError('ResourceNotFoundException')
                return {'SecretString': json.dumps({'key': 'k' * 40}) if SecretId == 'json' else 's' * 40}

            def get_public_key(self, KeyId):
                return {'PublicKey': session.private.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)}

            def generate_data_key(self, KeyId, KeySpec, EncryptionContext):
                plain = b'd' * 32; blob = b'wrapped-' + str(len(session.wrapped)).encode()
                session.wrapped[blob] = (plain, dict(EncryptionContext)); return {'Plaintext': plain, 'CiphertextBlob': blob}

            def decrypt(self, KeyId, CiphertextBlob, EncryptionContext):
                plain, context = session.wrapped[CiphertextBlob]
                if context != EncryptionContext:
                    raise FakeAwsError('InvalidCiphertextException')
                return {'Plaintext': plain}
        return Client()


def test_aws_reads_secrets_fields_and_kms_public_keys():
    aws = AWSKMSProvider('eu-north-1', session=FakeSession())
    assert aws.get_secret('evilgum/jwt') == 's' * 40
    assert aws.get_secret('json#key') == 'k' * 40
    assert aws.get_public_key('alias/evilgum-jwt').startswith('-----BEGIN PUBLIC KEY-----')
    with pytest.raises(KMSError, match='ResourceNotFoundException'):
        aws.get_secret('missing')
    with pytest.raises(KMSError):
        aws.get_secret('json#absent')
    with pytest.raises(KMSError):
        aws.get_secret('bad id with spaces')


def test_aws_without_boto3_fails_clearly(monkeypatch):
    import builtins
    real = builtins.__import__
    monkeypatch.setattr(builtins, '__import__', lambda name, *a, **k: (_ for _ in ()).throw(ImportError()) if name == 'boto3' else real(name, *a, **k))
    with pytest.raises(KMSError, match='boto3'):
        AWSKMSProvider('eu-north-1').get_secret('x')


def vault(handler, **kwargs):
    return HashiCorpVaultProvider('https://vault.example.com', 'tok', transport=httpx.MockTransport(handler), **kwargs)


def test_vault_kv2_read_with_namespace_and_field():
    seen = []
    def handler(request):
        seen.append(request)
        if request.url.path == '/v1/secret/data/evilgum/jwt':
            return httpx.Response(200, json={'data': {'data': {'value': 'v' * 40, 'other': 'o'}}})
        return httpx.Response(404)
    provider = vault(handler, namespace='team-a')
    assert provider.get_secret('evilgum/jwt') == 'v' * 40 and provider.get_secret('evilgum/jwt#other') == 'o'
    assert seen[0].headers['x-vault-token'] == 'tok' and seen[0].headers['x-vault-namespace'] == 'team-a'
    with pytest.raises(KMSError, match='not found'):
        provider.get_secret('nope')


def test_vault_refuses_plain_http_off_loopback_and_missing_token():
    with pytest.raises(KMSError):
        HashiCorpVaultProvider('http://vault.example.com', 'tok')
    with pytest.raises(KMSError):
        HashiCorpVaultProvider('https://vault.example.com', '')
    HashiCorpVaultProvider('http://127.0.0.1:8200', 'tok')


def test_vault_transit_wraps_data_keys():
    keys = {}
    def handler(request):
        body = json.loads(request.content)
        if '/datakey/plaintext/' in request.url.path:
            plain = base64.b64encode(b'p' * 32).decode(); keys['vault:v1:abc'] = (plain, body['context'])
            return httpx.Response(200, json={'data': {'plaintext': plain, 'ciphertext': 'vault:v1:abc'}})
        plain, context = keys[body['ciphertext']]
        return httpx.Response(200 if context == body['context'] else 400, json={'data': {'plaintext': plain}})
    sealer = EnvelopeSealer(vault(handler), 'evilgum')
    sealed = sealer.seal(b'upstream-token', {'workspace': 'egA'})
    assert sealer.unseal(sealed, {'workspace': 'egA'}) == b'upstream-token'
    with pytest.raises(KMSError):
        sealer.unseal(sealed, {'workspace': 'egB'})


def test_aws_envelope_binds_context_and_never_stores_the_data_key():
    sealer = EnvelopeSealer(AWSKMSProvider('eu-north-1', session=FakeSession()), 'alias/evilgum-data')
    sealed = sealer.seal(b'secret', {'workspace': 'egA', 'purpose': 'upstream'})
    assert 'secret' not in sealed and base64.b64encode(b'd' * 32).decode() not in sealed
    assert sealer.unseal(sealed, {'workspace': 'egA', 'purpose': 'upstream'}) == b'secret'
    with pytest.raises(KMSError):
        sealer.unseal(sealed, {'workspace': 'egA', 'purpose': 'other'})
    tampered = json.loads(sealed); tampered['body'] = base64.b64encode(b'x' * 30).decode()
    with pytest.raises(KMSError):
        sealer.unseal(json.dumps(tampered), {'workspace': 'egA', 'purpose': 'upstream'})


def test_local_wrapper_and_env_factory(tmp_path, monkeypatch):
    kek = tmp_path / 'kek'; kek.write_bytes(b'k' * 32)
    monkeypatch.delenv('EVILGUM_ENVELOPE_KEY_ID', raising=False)
    monkeypatch.setenv('EVILGUM_LOCAL_KEK_FILE', str(kek))
    sealer = kms.envelope_sealer_from_env()
    assert sealer.unseal(sealer.seal(b'x', {'a': 'b'}), {'a': 'b'}) == b'x'
    with pytest.raises(KMSError):
        LocalKeyWrapper(b'short')
    with pytest.raises(KMSError):
        kms.get_kms_provider('gcp')


def test_client_caches_by_kind_and_expires():
    calls = []
    class Provider:
        def get_secret(self, name): calls.append(('s', name)); return 'secret'
        def get_public_key(self, name): calls.append(('p', name)); return 'pem'
    now = [0.0]
    client = KMSClient(Provider(), cache_ttl_seconds=10, clock=lambda: now[0])
    assert client.resolve_secret('k') == 'secret' and client.resolve_public_key('k') == 'pem'
    client.resolve_secret('k'); now[0] = 11; client.resolve_secret('k')
    assert calls == [('s', 'k'), ('p', 'k'), ('s', 'k')]


def test_macaroon_root_key_can_come_from_the_kms(monkeypatch):
    monkeypatch.setenv('MACAROON_ROOT_KEY', 'from-env')
    monkeypatch.setenv('MACAROON_ROOT_KEY_SECRET_ID', 'EVILGUM_TEST_ROOT')
    monkeypatch.setenv('GATEWAY_KMS_PROVIDER', 'local')
    monkeypatch.setenv('EVILGUM_TEST_ROOT', 'r' * 40)
    assert kms.secret_from_env_or_kms('MACAROON_ROOT_KEY') == 'r' * 40
    monkeypatch.delenv('MACAROON_ROOT_KEY_SECRET_ID')
    assert kms.secret_from_env_or_kms('MACAROON_ROOT_KEY') == 'from-env'
