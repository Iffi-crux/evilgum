"""Verify provider-signed outcomes against the exact persisted gateway intent.

Keys are pinned by the operator for each provider. This authenticates a provider's
statement; it does not independently inspect the provider's underlying database.
"""
import base64
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FIELDS = {"version", "event_id", "intent_id", "provider", "tenant", "agent", "tool",
          "action", "resource_digest", "argument_digest", "policy_version", "state", "issued_at", "expires_at"}
BINDINGS = {"provider", "tenant", "agent", "tool", "action", "resource_digest", "argument_digest", "policy_version"}
DOMAIN = b"evilgum-provider-receipt-v1\x00"


def canonical_receipt(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _decode(value):
    raw = base64.b64decode(value, altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(raw).decode() != value:
        raise ValueError("non-canonical receipt encoding")
    return raw


class ProviderReceiptVerifier:
    def __init__(self, trusted_keys, clock=time.time):
        # {(provider identity, key id): Ed25519PublicKey}
        self.keys = dict(trusted_keys)
        self.clock = clock

    @classmethod
    def from_file(cls, path):
        from pathlib import Path
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(document, list) or not document:
            raise ValueError("receipt keys must be a nonempty array")
        keys = {}
        for entry in document:
            if set(entry) != {"provider", "key_id", "public_key_base64"}:
                raise ValueError("invalid receipt key entry")
            if not all(isinstance(v, str) and v for v in entry.values()):
                raise ValueError("invalid receipt key fields")
            identity = (entry["provider"], entry["key_id"])
            if identity in keys:
                raise ValueError("duplicate receipt key")
            keys[identity] = Ed25519PublicKey.from_public_bytes(base64.b64decode(entry["public_key_base64"], validate=True))
        return cls(keys)

    def verify(self, token, intent):
        try:
            if not isinstance(token, str) or len(token) > 16384:
                raise ValueError("invalid receipt size")
            envelope = json.loads(_decode(token))
            if set(envelope) != {"key_id", "payload", "signature"}:
                raise ValueError("invalid receipt envelope")
            payload = envelope["payload"]
            if not isinstance(payload, dict) or set(payload) != FIELDS:
                raise ValueError("invalid receipt fields")
            if type(payload["version"]) is not int or payload["version"] != 1:
                raise ValueError("unsupported receipt version")
            if any(not isinstance(payload[k], str) or not payload[k] or len(payload[k]) > 2048
                   for k in FIELDS - {"version", "issued_at", "expires_at"}):
                raise ValueError("invalid receipt coordinates")
            key = self.keys[(payload["provider"], envelope["key_id"])]
            key.verify(_decode(envelope["signature"]), DOMAIN + canonical_receipt(payload))
            if type(payload["issued_at"]) is not int or type(payload["expires_at"]) is not int:
                raise ValueError("invalid receipt timestamp")
            now = int(self.clock())
            if not 0 < payload["expires_at"] - payload["issued_at"] <= 300:
                raise ValueError("invalid receipt lifetime")
            if payload["issued_at"] > now + 30 or payload["expires_at"] <= now:
                raise ValueError("receipt expired or from the future")
            if payload["state"] not in {"COMPLETED", "REJECTED", "ROLLED_BACK"}:
                raise ValueError("invalid provider outcome")
            expected = json.loads(intent["coordinates"])
            if (payload["intent_id"] != intent["id"] or payload["tenant"] != intent["tenant"] or
                    any(payload[k] != expected[k] for k in BINDINGS)):
                raise ValueError("receipt does not match gateway intent")
            return payload
        except Exception as exc:
            raise ValueError("provider receipt rejected") from exc
