"""
Identity layer (AG-01, AG-11-admin, AG-15, AG-16).

V5 verified every JWT against MOCK_SECRET_KEY = "mock_secret_key" hardcoded in
proxy.py, and decided admin by `agent_id == "admin_agent"`. Anyone with the repo
could forge an admin token. This module:

  * verifies against an asymmetric key (RS256/ES256) supplied by a real IdP,
    or an HS256 secret in dev ONLY — loaded from the environment, never code;
  * REFUSES TO START on a missing / weak / known-placeholder secret;
  * requires exp, aud and iss on every token (no eternal / cross-audience tokens);
  * requires a non-empty sub (no silent collapse to "unknown_agent");
  * derives authority from scopes/roles claims, so admin is a *capability*
    (`mcp.admin` scope) proven by the IdP, not a guessable username.
"""
from __future__ import annotations

import asyncio
import logging
import math
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import jwt  # PyJWT

from interceptor.config import PolicyConfig
from interceptor.kms import get_kms_client

logger = logging.getLogger("gateway.auth")

# Secrets we refuse to boot with, so a demo secret can never reach production.
_BANNED_SECRETS = {
    "mock_secret_key", "secret", "changeme", "password", "test", "dev",
    "anti_gravity_root_key", "",
}
_MIN_SECRET_LEN = 32
_POOL_LOCK = threading.Lock()


class AuthError(Exception):
    """Raised for any authentication failure -> HTTP 401."""


@dataclass
class Principal:
    agent_id: str                 # sub claim
    scopes: List[str] = field(default_factory=list)
    roles: List[str] = field(default_factory=list)
    session_id: str = ""          # per-conversation taint scope (sid/jti), NOT the identity
    token_id: str = ""            # jti, for replay tracking
    tenant_id: str = "default"    # multi-tenant isolation (tenant/org/tid claim)
    issued_at: int = 0             # used for lifecycle/offboarding enforcement
    workload_id: str = ""          # optional signed machine-workload binding
    workload_epoch: int = 0
    expires_at: int = 0
    # Invisible gateway (end users of a public MCP server, signed by the portal):
    # identity values the owner's rules may reference ({user}, {claim:<name>}) and
    # the portal-signed user assertion relayed upstream as X-EvilGum-User.
    identity: Dict[str, str] = field(default_factory=dict)
    user_assertion: str = ""
    # The person behind an admin change made through the hosted portal (eg_actor claim
    # of a portal-signed admin token); recorded in the audit next to agent_id.
    actor: str = ""
    # EG-13: verified task context (eg_task claim of the verified token). It selects a
    # taint scope only when cfg.task_isolation is on; session_id (revocation) and
    # scope_id (rate limits) stay principal-wide. Never read from a header.
    task_id: str = ""
    task_inherits: Tuple[str, ...] = ()   # tasks whose state an approved handoff carries in
    # Read-only earlier scope of the same principal (eg_legacy_sid), so moving the
    # principal's sid never drops protection state recorded under the old one.
    legacy_session: str = ""

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    @property
    def scope_id(self) -> str:
        """Tenant-scoped principal key for shared state (rate limits; taint without a
        task) so tenants never collide."""
        import json
        return json.dumps([self.tenant_id, self.session_id], separators=(",", ":"), ensure_ascii=True)

    def taint_scope(self, task_isolation: bool) -> str:
        """The scope string taint decisions use (taint.task_scoped routes it).

        The principal scope (scope_id) unless the token carried a verified task
        claim and task isolation is on, or a legacy principal scope must also be read."""
        import json
        extra = {}
        if task_isolation and self.task_id:
            extra = {"task": self.task_id, "inherits": list(self.task_inherits)}
        if self.legacy_session and self.legacy_session != self.session_id:
            extra["legacy"] = self.legacy_session
        if not extra:
            return self.scope_id
        return json.dumps([self.tenant_id, self.session_id, extra], separators=(",", ":"),
                          ensure_ascii=True, sort_keys=True)


class JwtVerifier:
    JWKS_CONCURRENCY = 4

    def __init__(self, cfg: PolicyConfig):
        self.required_recovery_epoch = None
        self._jwks_pool = None
        self.cfg = cfg
        self.alg = cfg.jwt_alg
        if cfg.env == "prod" and self.alg.upper() not in {"RS256", "ES256"}:
            raise RuntimeError("Production JWT algorithm must be RS256 or ES256")
        self._jwk_client = None
        if cfg.jwt_jwks_url:
            if cfg.jwt_public_key:
                raise RuntimeError("Configure either GATEWAY_JWT_PUBLIC_KEY or GATEWAY_JWT_JWKS_URL")
            parsed = urlsplit(cfg.jwt_jwks_url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                    or parsed.query or parsed.fragment):
                raise RuntimeError("GATEWAY_JWT_JWKS_URL must be credential-free HTTPS")
            if not math.isfinite(cfg.jwt_jwks_ttl) or cfg.jwt_jwks_ttl <= 0:
                raise RuntimeError("GATEWAY_JWT_JWKS_TTL must be positive")
            # Cache the set for a bounded interval. Do not cache individual
            # signing keys indefinitely, or removed keys would outlive JWKS
            # rotation and revocation.
            self._jwk_client = jwt.PyJWKClient(
                cfg.jwt_jwks_url, cache_keys=False,
                lifespan=cfg.jwt_jwks_ttl, timeout=5,
            )
            self._key = None
        else:
            self._key = self._resolve_key(cfg)

    def _resolve_key(self, cfg: PolicyConfig) -> str:
        alg = cfg.jwt_alg.upper()
        kms = get_kms_client(cfg.kms_provider)
        
        if alg.startswith("HS"):
            if cfg.env == "prod":
                raise RuntimeError(
                    "Refusing to start: symmetric JWT (HS*) is not permitted in prod. "
                    "Set GATEWAY_JWT_ALG=RS256/ES256 with a real IdP public key."
                )
            
            # Fetch from KMS (fallback to env in dev)
            secret = kms.resolve_secret("GATEWAY_JWT_SECRET") if not cfg.jwt_secret else cfg.jwt_secret
            
            if not secret or secret.strip().lower() in _BANNED_SECRETS or len(secret) < _MIN_SECRET_LEN:
                raise RuntimeError(
                    "Refusing to start: GATEWAY_JWT_SECRET is missing, a known placeholder, "
                    f"or shorter than {_MIN_SECRET_LEN} chars. No secrets in source."
                )
            return secret
        # Asymmetric: public key (PEM) from env / IdP.
        pub_key = kms.resolve_public_key("GATEWAY_JWT_PUBLIC_KEY") if not cfg.jwt_public_key else cfg.jwt_public_key
        if not pub_key:
            raise RuntimeError(
                "Refusing to start: GATEWAY_JWT_PUBLIC_KEY (PEM) is required for asymmetric JWT."
            )
        return pub_key

    async def verify_async(self, token: str) -> Principal:
        """verify() without blocking the event loop. Static keys are checked
        inline (pure CPU, microseconds). With a JWKS URL, PyJWKClient may fetch
        the key set synchronously (cache expiry or an unknown kid), so the call
        runs on a dedicated pool of JWKS_CONCURRENCY threads: a slow IdP queues
        token checks there instead of stalling the loop or the default executor.
        PyJWT >= 2.10 also rate-limits refetches triggered by unknown kids."""
        if getattr(self, "_jwk_client", None) is None:
            return self.verify(token)
        if getattr(self, "_jwks_pool", None) is None:
            with _POOL_LOCK:
                if getattr(self, "_jwks_pool", None) is None:
                    self._jwks_pool = ThreadPoolExecutor(max_workers=self.JWKS_CONCURRENCY,
                                                         thread_name_prefix="evilgum-jwks")
        return await asyncio.get_running_loop().run_in_executor(self._jwks_pool, self.verify, token)

    def verify(self, token: str) -> Principal:
        try:
            key = (self._jwk_client.get_signing_key_from_jwt(token).key
                   if self._jwk_client is not None else self._key)
            payload = jwt.decode(
                token,
                key,
                algorithms=[self.alg],
                audience=self.cfg.jwt_audience,
                issuer=self.cfg.jwt_issuer,
                options={
                    "require": ["exp", "aud", "iss", "sub", "iat"],
                    "verify_exp": True,
                    "verify_aud": True,
                    "verify_iss": True,
                    "verify_signature": True,
                },
            )
        except jwt.PyJWTError as e:
            # Do not leak which check failed.
            raise AuthError("invalid or expired token") from e

        sub = payload.get("sub")
        if self.required_recovery_epoch and payload.get("eg_epoch") != self.required_recovery_epoch:
            raise AuthError("fresh recovery session required")
        if not sub or not isinstance(sub, str):
            raise AuthError("token missing subject")

        scopes = _as_list(payload.get("scope") or payload.get("scp") or payload.get("scopes"))
        roles = _as_list(payload.get("roles"))
        # Protection scope (EG-13): an explicit session id claim, which the issuer
        # sets to the principal; else the token id. Never a client-chosen value.
        session_id = payload.get("sid") or payload.get("jti") or f"{sub}:{payload.get('iat','')}"
        tenant_values = [payload[k] for k in ('tenant', 'org', 'tid') if k in payload]
        if any(not isinstance(v, str) or not v.strip() or len(v) > 512 for v in tenant_values):
            raise AuthError("invalid tenant identity")
        if len(set(tenant_values)) > 1:
            raise AuthError("ambiguous tenant identity")
        if self.cfg.require_tenant_claim and not tenant_values:
            raise AuthError("tenant identity required")
        tenant = tenant_values[0] if tenant_values else 'default'
        workload_id = payload.get('eg_workload', '')
        workload_epoch = payload.get('eg_workload_epoch', 0)
        if 'eg_workload' in payload or 'eg_workload_epoch' in payload:
            if (not isinstance(workload_id, str) or not 1 <= len(workload_id) <= 256
                    or type(workload_epoch) is not int or not 1 <= workload_epoch < 2**63
                    or type(payload.get('iat')) is not int or type(payload.get('exp')) is not int
                    or any(not isinstance(payload.get(k), str) or not 1 <= len(payload[k]) <= 512
                           for k in ('sid', 'jti'))):
                raise AuthError('invalid workload identity claims')
        identity, user_assertion = _public_user_claims(payload)
        task_id, task_inherits = _task_claim(payload)
        legacy_session = _legacy_session_claim(payload)
        actor = payload.get("eg_actor", "")
        if not isinstance(actor, str) or len(actor) > 256 or (actor and not _IDENTITY_VALUE.fullmatch(actor)):
            raise AuthError("invalid actor claim")
        return Principal(
            agent_id=sub,
            scopes=scopes,
            roles=roles,
            session_id=str(session_id),
            token_id=str(payload.get("jti", "")),
            tenant_id=str(tenant),
            issued_at=payload.get("iat") if type(payload.get("iat")) is int else 0,
            workload_id=workload_id,
            workload_epoch=workload_epoch,
            expires_at=payload.get('exp') if type(payload.get('exp')) is int else 0,
            identity=identity,
            user_assertion=user_assertion,
            actor=actor,
            task_id=task_id,
            task_inherits=task_inherits,
            legacy_session=legacy_session,
        )


_IDENTITY_KEY = re.compile(r"user|claim:[A-Za-z0-9_:.\-/]{1,64}")
_IDENTITY_VALUE = re.compile(r"[^\x00-\x1f\x7f]{1,256}")
_ASSERTION = re.compile(r"[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")


_TASK_ID = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_MAX_TASK_INHERITS = 8


def _task_claim(payload):
    """(task id, inherited task ids) of a verified eg_task claim; malformed refuses the token.

    The claim exists only inside a token whose signature was verified (the hosted
    portal adds it after checking a gateway-issued task handle). No header or
    other client-chosen value can set it."""
    if "eg_task" not in payload:
        return "", ()
    task = payload["eg_task"]
    if not isinstance(task, dict) or "id" not in task or set(task) - {"id", "inherits"}:
        raise AuthError("invalid task claim")
    task_id, inherits = task["id"], task.get("inherits", [])
    if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
        raise AuthError("invalid task claim")
    if (not isinstance(inherits, list) or len(inherits) > _MAX_TASK_INHERITS
            or any(not isinstance(i, str) or not _TASK_ID.fullmatch(i) or i == task_id for i in inherits)
            or len(set(inherits)) != len(inherits)):
        raise AuthError("invalid task claim")
    return task_id, tuple(inherits)


def _legacy_session_claim(payload):
    if "eg_legacy_sid" not in payload:
        return ""
    value = payload["eg_legacy_sid"]
    if not isinstance(value, str) or not _IDENTITY_VALUE.fullmatch(value) or len(value) > 512:
        raise AuthError("invalid legacy session claim")
    return value


def _public_user_claims(payload):
    """eg_identity / eg_user from a verified token; anything malformed refuses the token."""
    identity = payload.get("eg_identity", {})
    if (not isinstance(identity, dict) or len(identity) > 16
            or not all(isinstance(k, str) and _IDENTITY_KEY.fullmatch(k) and isinstance(v, str)
                       and _IDENTITY_VALUE.fullmatch(v) for k, v in identity.items())):
        raise AuthError("invalid identity claims")
    assertion = payload.get("eg_user", "")
    if not isinstance(assertion, str) or len(assertion) > 4096 or (assertion and not _ASSERTION.fullmatch(assertion)):
        raise AuthError("invalid user assertion")
    return dict(identity), assertion


def _as_list(v) -> List[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [s for s in v.replace(",", " ").split() if s]
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    return []


def require_admin(principal: Principal, cfg: PolicyConfig) -> None:
    """Admin is a proven scope, not a username (AG-11-admin)."""
    if not principal.has_scope(cfg.admin_scope):
        raise AuthError("admin scope required")
