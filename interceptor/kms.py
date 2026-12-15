"""
Key Management Service (KMS) integration layer (AG-15).

Secrets (JWT secret, public key, macaroon root key) come from one of:

* ``local``: environment variables. Development and single-host installs only.
* ``aws``: AWS Secrets Manager for secrets, AWS KMS GetPublicKey for public keys
  (an ``arn:aws:kms:`` / ``alias/`` / key-id value is read from KMS, any other name
  from Secrets Manager). Needs ``boto3`` (``pip install boto3``) and the host's IAM
  role; the region comes from ``AWS_REGION`` / ``AWS_DEFAULT_REGION``.
* ``vault``: HashiCorp Vault KV version 2 over HTTPS (``VAULT_ADDR``, ``VAULT_TOKEN``
  or ``VAULT_TOKEN_FILE``, optional ``VAULT_NAMESPACE``, ``VAULT_KV_MOUNT`` default
  ``secret``). A secret id is ``path`` or ``path#field`` (default field ``value``).

Lookups are cached for five minutes. A provider error raises ``KMSError`` (never
returns a silently empty key), so the gateway refuses to start rather than run
with a missing key.

Envelope encryption (``EnvelopeSealer``) protects data at rest with a fresh
AES-256-GCM data key per value; only the data key is wrapped by the KMS (AWS KMS
GenerateDataKey/Decrypt, or Vault Transit encrypt/decrypt), so key material never
leaves the KMS and revoking the KMS key makes every sealed value unreadable.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Callable, Optional, Protocol
from urllib.parse import quote, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger("gateway.kms")

_SECRET_ID = re.compile(r"[A-Za-z0-9_./:@+=,-]{1,512}(#[A-Za-z0-9_.-]{1,128})?")
_KMS_KEY = re.compile(r"(arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)/[A-Za-z0-9/_-]+|alias/[A-Za-z0-9/_-]+"
                      r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})")
ENVELOPE_VERSION = 1


class KMSError(RuntimeError):
    """A key could not be read or used. The message never contains key material."""


class KMSProvider(Protocol):
    """Interface for any Key Management Service provider."""
    def get_public_key(self, key_id: str) -> Optional[str]:
        ...
    def get_secret(self, secret_id: str) -> Optional[str]:
        ...


def _check_id(value: str) -> str:
    if not isinstance(value, str) or not _SECRET_ID.fullmatch(value):
        raise KMSError("invalid secret or key id")
    return value


class LocalMockKMS:
    """Fallback KMS that reads from environment variables (Dev/Community only)."""
    def __init__(self):
        logger.warning("Using LocalMockKMS. Secrets will be read from environment variables.")

    def get_public_key(self, key_id: str) -> Optional[str]:
        return os.environ.get(key_id)

    def get_secret(self, secret_id: str) -> Optional[str]:
        return os.environ.get(secret_id)


class AWSKMSProvider:
    """AWS Secrets Manager (secrets) and AWS KMS (public keys, data keys) through boto3."""
    def __init__(self, region: Optional[str] = None, *, session: Any = None):
        self.region = region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"
        self._session = session
        self._clients: dict[str, Any] = {}
        logger.info("Initialized AWS KMS provider in %s", self.region)

    def _client(self, service: str):
        if service not in self._clients:
            session = self._session
            if session is None:
                try:
                    import boto3  # optional dependency, only for this provider
                except ImportError:
                    raise KMSError("GATEWAY_KMS_PROVIDER=aws needs boto3 installed (pip install boto3)") from None
                session = boto3.session.Session(region_name=self.region)
            self._clients[service] = session.client(service, region_name=self.region)
        return self._clients[service]

    @staticmethod
    def _fail(action: str, error: Exception) -> KMSError:
        code = getattr(error, "response", {}).get("Error", {}).get("Code") if hasattr(error, "response") else None
        return KMSError(f"AWS {action} failed" + (f" ({code})" if code else f" ({type(error).__name__})"))

    def get_public_key(self, key_id: str) -> Optional[str]:
        _check_id(key_id)
        if not _KMS_KEY.fullmatch(key_id):
            return self.get_secret(key_id)          # a PEM stored in Secrets Manager
        try:
            der = self._client("kms").get_public_key(KeyId=key_id)["PublicKey"]
        except KMSError:
            raise
        except Exception as error:
            raise self._fail("KMS GetPublicKey", error) from None
        key = serialization.load_der_public_key(der)
        return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def get_secret(self, secret_id: str) -> Optional[str]:
        _check_id(secret_id)
        name, _, field = secret_id.partition("#")
        try:
            response = self._client("secretsmanager").get_secret_value(SecretId=name)
        except KMSError:
            raise
        except Exception as error:
            raise self._fail("Secrets Manager GetSecretValue", error) from None
        value = response.get("SecretString")
        if value is None and response.get("SecretBinary") is not None:
            value = bytes(response["SecretBinary"]).decode()
        if field:
            try:
                value = json.loads(value)[field]
            except (TypeError, ValueError, KeyError):
                raise KMSError("secret field not found") from None
        return value if isinstance(value, str) else None

    # data keys for envelope encryption
    def generate_data_key(self, key_id: str, context: dict[str, str]) -> tuple[bytes, bytes]:
        try:
            out = self._client("kms").generate_data_key(KeyId=key_id, KeySpec="AES_256", EncryptionContext=context)
        except KMSError:
            raise
        except Exception as error:
            raise self._fail("KMS GenerateDataKey", error) from None
        return out["Plaintext"], out["CiphertextBlob"]

    def decrypt_data_key(self, key_id: str, wrapped: bytes, context: dict[str, str]) -> bytes:
        try:
            return self._client("kms").decrypt(KeyId=key_id, CiphertextBlob=wrapped, EncryptionContext=context)["Plaintext"]
        except KMSError:
            raise
        except Exception as error:
            raise self._fail("KMS Decrypt", error) from None


def _vault_address(addr: str) -> str:
    parts = urlsplit(addr or "")
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.query or parts.fragment:
        raise KMSError("VAULT_ADDR must be an https:// URL")
    if parts.scheme == "http":
        host = parts.hostname
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if not loopback:
            raise KMSError("VAULT_ADDR must use https except on loopback")
    return addr.rstrip("/")


class HashiCorpVaultProvider:
    """HashiCorp Vault KV v2 (secrets, public keys) and Transit (data keys) over HTTPS."""
    def __init__(self, vault_addr: str, token: str, *, namespace: Optional[str] = None, mount: str = "secret",
                 transit_mount: str = "transit", transport: Any = None, timeout: float = 10.0):
        self.vault_addr = _vault_address(vault_addr)
        if not token:
            raise KMSError("Vault needs VAULT_TOKEN or VAULT_TOKEN_FILE")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", mount) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", transit_mount):
            raise KMSError("invalid Vault mount name")
        self._token = token
        self.namespace = namespace
        self.mount, self.transit_mount = mount, transit_mount
        self._transport, self._timeout = transport, timeout
        logger.info("Initialized HashiCorp Vault provider at %s", self.vault_addr)

    def _request(self, method: str, path: str, body: Optional[dict] = None) -> dict:
        import httpx
        headers = {"X-Vault-Token": self._token}
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        try:
            with httpx.Client(transport=self._transport, timeout=self._timeout, follow_redirects=False, trust_env=False) as client:
                response = client.request(method, f"{self.vault_addr}/v1/{path}", headers=headers, json=body)
        except httpx.HTTPError as error:
            raise KMSError(f"Vault request failed ({type(error).__name__})") from None
        if response.status_code == 404:
            raise KMSError("Vault secret not found")
        if response.status_code != 200:
            raise KMSError(f"Vault returned HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError:
            raise KMSError("Vault returned invalid JSON") from None

    def get_secret(self, secret_id: str) -> Optional[str]:
        _check_id(secret_id)
        path, _, field = secret_id.partition("#")
        data = self._request("GET", f"{self.mount}/data/{quote(path.strip('/'), safe='/')}")
        try:
            value = data["data"]["data"][field or "value"]
        except (KeyError, TypeError):
            raise KMSError("Vault secret field not found") from None
        return value if isinstance(value, str) else None

    def get_public_key(self, key_id: str) -> Optional[str]:
        return self.get_secret(key_id)

    def generate_data_key(self, key_id: str, context: dict[str, str]) -> tuple[bytes, bytes]:
        _check_id(key_id)
        ctx = base64.b64encode(json.dumps(context, sort_keys=True).encode()).decode()
        data = self._request("POST", f"{self.transit_mount}/datakey/plaintext/{quote(key_id, safe='')}",
                             {"bits": 256, "context": ctx})["data"]
        return base64.b64decode(data["plaintext"]), data["ciphertext"].encode()

    def decrypt_data_key(self, key_id: str, wrapped: bytes, context: dict[str, str]) -> bytes:
        _check_id(key_id)
        ctx = base64.b64encode(json.dumps(context, sort_keys=True).encode()).decode()
        data = self._request("POST", f"{self.transit_mount}/decrypt/{quote(key_id, safe='')}",
                             {"ciphertext": wrapped.decode(), "context": ctx})["data"]
        return base64.b64decode(data["plaintext"])


class LocalKeyWrapper:
    """Development data-key wrapping with a local 32-byte key (EVILGUM_LOCAL_KEK_FILE). Not for production."""
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise KMSError("local key-encryption key must be 32 bytes")
        self._kek = AESGCM(key)

    def generate_data_key(self, key_id: str, context: dict[str, str]) -> tuple[bytes, bytes]:
        data_key = AESGCM.generate_key(256)
        nonce = secrets.token_bytes(12)
        return data_key, nonce + self._kek.encrypt(nonce, data_key, _aad(key_id, context))

    def decrypt_data_key(self, key_id: str, wrapped: bytes, context: dict[str, str]) -> bytes:
        try:
            return self._kek.decrypt(wrapped[:12], wrapped[12:], _aad(key_id, context))
        except Exception:
            raise KMSError("data key could not be unwrapped") from None


def _aad(key_id: str, context: dict[str, str]) -> bytes:
    return json.dumps({"v": ENVELOPE_VERSION, "key": key_id, "context": context}, sort_keys=True).encode()


class EnvelopeSealer:
    """Seal values at rest: AES-256-GCM per value, data key wrapped by the KMS.

    ``context`` (for example {"workspace": "eg...", "purpose": "upstream-token"}) is bound
    into both the KMS wrap and the AEAD, so a sealed value moved to another workspace or
    purpose does not open.
    """
    def __init__(self, provider: Any, key_id: str):
        if not hasattr(provider, "generate_data_key") or not hasattr(provider, "decrypt_data_key"):
            raise KMSError("this KMS provider cannot wrap data keys")
        self.provider, self.key_id = provider, _check_id(key_id)

    def seal(self, plaintext: bytes, context: dict[str, str]) -> str:
        if not isinstance(plaintext, (bytes, bytearray)) or not isinstance(context, dict):
            raise KMSError("seal needs bytes and a context object")
        data_key, wrapped = self.provider.generate_data_key(self.key_id, context)
        nonce = secrets.token_bytes(12)
        body = AESGCM(data_key).encrypt(nonce, bytes(plaintext), _aad(self.key_id, context))
        b64 = lambda raw: base64.b64encode(raw).decode()
        return json.dumps({"v": ENVELOPE_VERSION, "key": self.key_id, "wrapped": b64(wrapped),
                           "nonce": b64(nonce), "body": b64(body)}, separators=(",", ":"))

    def unseal(self, envelope: str, context: dict[str, str]) -> bytes:
        try:
            item = json.loads(envelope)
            if item["v"] != ENVELOPE_VERSION or item["key"] != self.key_id:
                raise ValueError
            wrapped, nonce, body = (base64.b64decode(item[k], validate=True) for k in ("wrapped", "nonce", "body"))
        except (ValueError, KeyError, TypeError):
            raise KMSError("not a sealed value for this key") from None
        data_key = self.provider.decrypt_data_key(self.key_id, wrapped, context)
        try:
            return AESGCM(data_key).decrypt(nonce, body, _aad(self.key_id, context))
        except Exception:
            raise KMSError("sealed value does not open with this context") from None


class KMSClient:
    """
    The main KMS Client used by the gateway. Caches keys in memory to prevent
    high latency calls to the external KMS on every single request.
    """
    def __init__(self, provider: KMSProvider, cache_ttl_seconds: int = 300, clock: Callable[[], float] = time.time):
        self.provider = provider
        self.cache_ttl = cache_ttl_seconds
        self._clock = clock
        self._cache: dict[str, tuple[str, float]] = {}

    def _get_cached(self, key: str) -> Optional[str]:
        if key in self._cache:
            val, expiry = self._cache[key]
            if self._clock() < expiry:
                return val
            del self._cache[key]
        return None

    def _set_cached(self, key: str, value: str):
        self._cache[key] = (value, self._clock() + self.cache_ttl)

    def resolve_public_key(self, key_id: str) -> Optional[str]:
        """Resolves an asymmetric public key (PEM)."""
        cached = self._get_cached("pub:" + key_id)
        if cached:
            return cached
        val = self.provider.get_public_key(key_id)
        if val:
            self._set_cached("pub:" + key_id, val)
        return val

    def resolve_secret(self, secret_id: str) -> Optional[str]:
        """Resolves a symmetric secret (e.g. for HS256)."""
        cached = self._get_cached("sec:" + secret_id)
        if cached:
            return cached
        val = self.provider.get_secret(secret_id)
        if val:
            self._set_cached("sec:" + secret_id, val)
        return val


def _vault_token() -> str:
    token = os.environ.get("VAULT_TOKEN", "")
    path = os.environ.get("VAULT_TOKEN_FILE")
    if not token and path:
        token = Path(path).read_text(encoding="utf-8").strip()
    return token


def get_kms_provider(provider_name: str = "local") -> Any:
    provider_name = (provider_name or "local").lower().strip()
    if provider_name == "aws":
        return AWSKMSProvider()
    if provider_name == "vault":
        return HashiCorpVaultProvider(os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200"), _vault_token(),
                                      namespace=os.environ.get("VAULT_NAMESPACE") or None,
                                      mount=os.environ.get("VAULT_KV_MOUNT", "secret"),
                                      transit_mount=os.environ.get("VAULT_TRANSIT_MOUNT", "transit"))
    if provider_name != "local":
        raise KMSError("GATEWAY_KMS_PROVIDER must be local, aws or vault")
    return LocalMockKMS()


def get_kms_client(provider_name: str = "local") -> KMSClient:
    """Factory to instantiate the configured KMS provider."""
    return KMSClient(provider=get_kms_provider(provider_name))


def secret_from_env_or_kms(name: str) -> str:
    """``<name>_SECRET_ID`` set: read that secret from the configured KMS provider;
    otherwise the plain ``<name>`` environment variable. Empty string when absent."""
    secret_id = os.environ.get(name + "_SECRET_ID")
    if secret_id:
        return get_kms_client(os.environ.get("GATEWAY_KMS_PROVIDER", "local")).resolve_secret(secret_id) or ""
    return os.environ.get(name, "")


def envelope_sealer_from_env() -> Optional[EnvelopeSealer]:
    """The sealer configured by EVILGUM_ENVELOPE_KEY_ID (KMS key / Vault transit key) or
    EVILGUM_LOCAL_KEK_FILE (development); None when neither is set."""
    key_id = os.environ.get("EVILGUM_ENVELOPE_KEY_ID")
    if key_id:
        return EnvelopeSealer(get_kms_provider(os.environ.get("GATEWAY_KMS_PROVIDER", "local")), key_id)
    kek_file = os.environ.get("EVILGUM_LOCAL_KEK_FILE")
    if kek_file:
        return EnvelopeSealer(LocalKeyWrapper(Path(kek_file).read_bytes()), "local")
    return None
