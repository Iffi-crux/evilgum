"""Gateway-local, attenuated agent delegation with durable lineage.

These are EvilGum capability tokens, not OAuth access tokens. EvilGum remains
an OAuth resource server; cross-domain OAuth token exchange belongs at the
deployment's authorization server. Every capability token is registered in
durable state so complete ancestor verification and revocation fail closed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from collections.abc import Iterable


MAX_DEPTH = 8
MAX_CAPABILITIES = 32
MAX_TEXT = 512


def _b(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _u(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _coordinate(value, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_TEXT:
        raise ValueError(f"invalid delegation {label}")
    return value


def _capabilities(values: Iterable[str]) -> list[str]:
    if isinstance(values, (str, bytes)):
        raise ValueError("invalid delegation capabilities")
    try:
        rendered = list(values)
    except TypeError as exc:
        raise ValueError("invalid delegation capabilities") from exc
    if not 1 <= len(rendered) <= MAX_CAPABILITIES:
        raise ValueError("capabilities required")
    normalized = sorted({_coordinate(value, "capability") for value in rendered})
    if len(normalized) != len(rendered):
        raise ValueError("delegation capabilities must be unique")
    return normalized


class DelegationAuthority:
    def __init__(self, secret: bytes, clock=time.time, path=None):
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("delegation secret must be at least 32 bytes")
        self.secret = secret
        self.clock = clock
        self.issued = {}
        self.revoked = set()
        self.subject_revoked_at = {}
        self.session_revoked = set()
        self.tenant_revoked_at = {}
        if path is not None:
            from interceptor.security_storage import DurableMap

            self.issued = DurableMap(path, "delegation-issued")
            self.revoked = DurableMap(path, "delegation-revoked")
            self.subject_revoked_at = DurableMap(path, "delegation-subject-revoked-at")
            self.session_revoked = DurableMap(path, "delegation-session-revoked")
            self.tenant_revoked_at = DurableMap(path, "delegation-tenant-revoked-at")

    @staticmethod
    def _subject_key(tenant: str, subject: str) -> str:
        return json.dumps([tenant, subject], separators=(",", ":"))

    @staticmethod
    def _session_key(tenant: str, session_id: str) -> str:
        return json.dumps([tenant, session_id], separators=(",", ":"))

    def _sign(self, payload: dict) -> str:
        body = _b(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        signature = hmac.new(self.secret, body.encode(), hashlib.sha256).digest()
        return body + "." + _b(signature)

    def _decode(self, token: str) -> dict:
        try:
            if not isinstance(token, str) or len(token) > 8192:
                raise ValueError
            body, signature = token.split(".", 1)
            if _b(_u(signature)) != signature:
                raise ValueError
            expected = hmac.new(self.secret, body.encode(), hashlib.sha256).digest()
            if not hmac.compare_digest(expected, _u(signature)):
                raise ValueError
            data = json.loads(_u(body))
            required = {"id", "parent", "tenant", "sub", "capabilities", "iat", "exp", "depth", "session_id"}
            if not isinstance(data, dict) or set(data) != required:
                raise ValueError
            _coordinate(data["id"], "id")
            _coordinate(data["tenant"], "tenant")
            _coordinate(data["sub"], "subject")
            if data["session_id"] is not None:
                _coordinate(data["session_id"], "session")
            capabilities = _capabilities(data["capabilities"])
            if capabilities != data["capabilities"]:
                raise ValueError
            if data["parent"] is not None:
                _coordinate(data["parent"], "parent")
            if (type(data["iat"]) is not int or type(data["exp"]) is not int
                    or type(data["depth"]) is not int or not 0 <= data["depth"] <= MAX_DEPTH
                    or data["exp"] <= data["iat"]):
                raise ValueError
        except Exception as exc:
            raise ValueError("invalid delegation token") from exc
        if data["exp"] <= int(self.clock()):
            raise ValueError("delegation expired")
        if data["id"] in self.revoked:
            raise ValueError("delegation revoked")
        cutoff = self.subject_revoked_at.get(self._subject_key(data["tenant"], data["sub"]))
        if cutoff is not None and data["iat"] <= cutoff:
            raise ValueError("delegation subject revoked")
        t_cutoff = self.tenant_revoked_at.get(data["tenant"])
        if t_cutoff is not None and data["iat"] <= t_cutoff:
            raise ValueError("delegation tenant revoked")
        if data.get("session_id") and self._session_key(data["tenant"], data["session_id"]) in self.session_revoked:
            raise ValueError("delegation session revoked")
        return data

    def issue_root(self, *, tenant, subject, capabilities, ttl_seconds=600, session_id=None):
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600:
            raise ValueError("invalid delegation ttl")
        tenant = _coordinate(tenant, "tenant")
        subject = _coordinate(subject, "subject")
        if session_id is not None:
            session_id = _coordinate(session_id, "session")
        capabilities = _capabilities(capabilities)
        now = int(self.clock())
        payload = {
            "id": str(uuid.uuid4()),
            "parent": None,
            "tenant": tenant,
            "sub": subject,
            "capabilities": capabilities,
            "iat": now,
            "exp": now + ttl_seconds,
            "depth": 0,
            "session_id": session_id,
        }
        token = self._sign(payload)
        self.issued[payload["id"]] = token
        return token

    def delegate(self, parent_token, *, subject, capabilities, ttl_seconds=300, session_id=None):
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600:
            raise ValueError("invalid delegation ttl")
        chain = self.verify_chain(parent_token)
        parent = chain[-1]
        requested = _capabilities(capabilities)
        if not set(requested) <= set(parent["capabilities"]):
            raise ValueError("delegation privilege expansion")
        if parent["depth"] >= MAX_DEPTH:
            raise ValueError("delegation chain too deep")
        subject = _coordinate(subject, "subject")
        child_session = session_id if session_id is not None else parent["session_id"]
        if child_session is not None:
            child_session = _coordinate(child_session, "session")
        now = int(self.clock())
        expiration = min(parent["exp"], now + ttl_seconds)
        if expiration <= now:
            raise ValueError("delegation expired")
        payload = {
            "id": str(uuid.uuid4()),
            "parent": parent["id"],
            "tenant": parent["tenant"],
            "sub": subject,
            "capabilities": requested,
            "iat": now,
            "exp": expiration,
            "depth": parent["depth"] + 1,
            "session_id": child_session,
        }
        token = self._sign(payload)
        self.issued[payload["id"]] = token
        return token

    def exchange_for_principal(self, parent_token, principal, *, subject, session_id,
                               capabilities, ttl_seconds=300):
        """Attenuate a token held by the authenticated current actor."""
        session_id = _coordinate(session_id, "session")
        parent = self.verify(parent_token)
        if (parent["tenant"] != principal.tenant_id
                or parent["sub"] != principal.agent_id
                or parent["session_id"] != principal.session_id):
            raise ValueError("delegation parent is not bound to the authenticated actor")
        return self.delegate(
            parent_token,
            subject=subject,
            session_id=session_id,
            capabilities=capabilities,
            ttl_seconds=ttl_seconds,
        )

    def verify_chain(self, token: str) -> list[dict]:
        leaf = self._decode(token)
        if self.issued.get(leaf["id"]) != token:
            raise ValueError("delegation not registered")
        reverse_chain = [leaf]
        current = leaf
        seen = {leaf["id"]}
        while current["parent"] is not None:
            parent_token = self.issued.get(current["parent"])
            if not parent_token:
                raise ValueError("delegation parent unavailable")
            parent = self._decode(parent_token)
            if parent["id"] in seen:
                raise ValueError("delegation cycle")
            seen.add(parent["id"])
            if (parent["tenant"] != current["tenant"]
                    or not set(current["capabilities"]) <= set(parent["capabilities"])
                    or current["exp"] > parent["exp"]
                    or current["iat"] < parent["iat"]
                    or current["depth"] != parent["depth"] + 1):
                raise ValueError("invalid delegation attenuation")
            reverse_chain.append(parent)
            current = parent
        if current["depth"] != 0:
            raise ValueError("invalid delegation root")
        return list(reversed(reverse_chain))

    def verify(self, token):
        return self.verify_chain(token)[-1]

    def revoke_subject(self, tenant, subject):
        tenant = _coordinate(tenant, "tenant")
        subject = _coordinate(subject, "subject")
        self.subject_revoked_at[self._subject_key(tenant, subject)] = int(self.clock())

    def revoke_session(self, tenant, session_id):
        tenant = _coordinate(tenant, "tenant")
        session_id = _coordinate(session_id, "session")
        key = self._session_key(tenant, session_id)
        if isinstance(self.session_revoked, set):
            self.session_revoked.add(key)
        else:
            self.session_revoked[key] = True

    def revoke_tenant(self, tenant):
        tenant = _coordinate(tenant, "tenant")
        self.tenant_revoked_at[tenant] = int(self.clock())

    def revoke(self, token_or_id):
        ident = self._decode(token_or_id)["id"] if isinstance(token_or_id, str) and "." in token_or_id else token_or_id
        ident = _coordinate(ident, "id")
        if isinstance(self.revoked, set):
            self.revoked.add(ident)
        else:
            self.revoked[ident] = True
        # Descendants fail because verification walks through this ancestor.

    def revoke_for_tenant(self, ident, tenant):
        ident = _coordinate(ident, "id")
        tenant = _coordinate(tenant, "tenant")
        token = self.issued.get(ident)
        if token is None:
            return False
        try:
            payload = self.verify(token)
        except ValueError:
            return False
        if payload["tenant"] != tenant:
            return False
        self.revoke(ident)
        return True
