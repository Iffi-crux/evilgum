"""Secure deployment defaults & versioned session secret rotation (SELFHOSTED-011).

Provides:
1. DeploymentDefaultsValidator: Pre-flight checks auditing Compose port bindings,
   sample admin passwords, and unencrypted transport.
2. SessionSecretManager: Versioned session token signing with atomic secret rotation
   that strictly invalidates all pre-rotation active sessions.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from interceptor.security_storage import ClosingConnection


class DeploymentSecurityError(ValueError):
    """Base exception for deployment security errors."""


class InsecureBindingError(DeploymentSecurityError):
    """Raised when a service binds ports permissively to all interfaces (0.0.0.0)."""


class InsecureCredentialError(DeploymentSecurityError):
    """Raised when sample, default, or weak passwords/secrets are detected."""


class SessionSecurityError(ValueError):
    """Base exception for session security errors."""


class InvalidSessionSecretError(SessionSecurityError):
    """Raised when a session signature is invalid or tampered."""


class SessionExpiredByRotationError(SessionSecurityError):
    """Raised when a session token was signed with a secret version that has been rotated/revoked."""


BANNED_PASSWORDS: Set[str] = {
    "admin", "password", "changeme", "admin123", "administrator",
    "root", "example_admin_password", "default", "123456", "secret",
    "guest", "test", "demo",
}

BANNED_SECRETS: Set[str] = {
    "mock_secret_key", "secret", "changeme", "password", "test", "dev",
    "anti_gravity_root_key", "tapflow_secret", "sample_session_secret",
    "default_jwt_secret", "jwt_secret",
}

MIN_SECRET_LEN = 32


class DeploymentDefaultsValidator:
    """Pre-flight validator for self-hosted deployment manifests and environment variables."""

    @staticmethod
    def parse_port_binding(port_entry: str | Dict[str, Any]) -> Dict[str, Any]:
        """Parses a port entry string (e.g. '8080', '4000:4000', '127.0.0.1:8080:8080') or dict."""
        host_ip: Optional[str] = None
        host_port: Optional[int] = None
        container_port: Optional[int] = None

        if isinstance(port_entry, dict):
            host_ip = port_entry.get("host_ip")
            host_port = port_entry.get("published")
            container_port = port_entry.get("target")
        elif isinstance(port_entry, str):
            parts = port_entry.split(":")
            if len(parts) == 1:
                # e.g. "8080" -> binds to 0.0.0.0
                container_port = int(parts[0])
                host_ip = "0.0.0.0"
                host_port = container_port
            elif len(parts) == 2:
                # e.g. "4000:4000" -> binds to 0.0.0.0
                host_port = int(parts[0])
                container_port = int(parts[1])
                host_ip = "0.0.0.0"
            elif len(parts) == 3:
                # e.g. "127.0.0.1:8080:8080"
                host_ip = parts[0]
                host_port = int(parts[1])
                container_port = int(parts[2])

        is_permissive = host_ip in {"0.0.0.0", "::", "*", "", None}
        return {
            "host_ip": host_ip,
            "host_port": host_port,
            "container_port": container_port,
            "is_permissive": is_permissive,
        }

    @classmethod
    def audit_port_bindings(
        cls,
        ports: List[Any],
        *,
        service_name: str = "service",
        fail_closed: bool = True,
    ) -> List[Dict[str, Any]]:
        findings = []
        for p in ports:
            parsed = cls.parse_port_binding(p)
            if parsed["is_permissive"]:
                finding = {
                    "service": service_name,
                    "issue": "permissive_port_binding",
                    "host_ip": parsed["host_ip"],
                    "port": parsed["host_port"],
                    "message": f"Service '{service_name}' binds port {parsed['host_port']} to all interfaces (0.0.0.0)",
                }
                findings.append(finding)
                if fail_closed:
                    raise InsecureBindingError(
                        f"Refusing to start: service '{service_name}' binds port {parsed['host_port']} to all interfaces (0.0.0.0). "
                        "Explicit host binding (e.g. 127.0.0.1) required for secure self-hosting."
                    )
        return findings

    @classmethod
    def audit_credentials(
        cls,
        env_vars: Dict[str, str],
        *,
        fail_closed: bool = True,
    ) -> List[Dict[str, Any]]:
        findings = []
        for k, v in env_vars.items():
            if not isinstance(v, str):
                continue
            v_lower = v.strip().lower()
            k_upper = k.upper()

            # 1. Password audit
            if any(term in k_upper for term in ["PASSWORD", "PASSWD", "ADMIN_PASS"]):
                if v_lower in BANNED_PASSWORDS or len(v.strip()) < 8:
                    finding = {
                        "variable": k,
                        "issue": "insecure_default_password",
                        "message": f"Environment variable '{k}' uses a known default or weak password",
                    }
                    findings.append(finding)
                    if fail_closed:
                        raise InsecureCredentialError(
                            f"Refusing to start: environment variable '{k}' uses a sample/default password ('{v}'). "
                            "Secure random credentials must be configured."
                        )

            # 2. Secret / token audit
            if any(term in k_upper for term in ["SECRET", "PRIVATE_KEY", "SIGNING_KEY", "ROOT_KEY"]):
                if v_lower in BANNED_SECRETS or len(v.strip()) < MIN_SECRET_LEN:
                    finding = {
                        "variable": k,
                        "issue": "weak_or_placeholder_secret",
                        "message": f"Environment variable '{k}' uses a known placeholder or secret shorter than {MIN_SECRET_LEN} chars",
                    }
                    findings.append(finding)
                    if fail_closed:
                        raise InsecureCredentialError(
                            f"Refusing to start: environment variable '{k}' uses a known placeholder secret or is shorter than {MIN_SECRET_LEN} chars."
                        )
        return findings

    @classmethod
    def audit_compose_manifest(
        cls,
        compose_dict: Dict[str, Any],
        *,
        fail_closed: bool = True,
    ) -> Dict[str, Any]:
        """Comprehensive audit of a Docker Compose service definition dictionary."""
        all_findings = []
        services = compose_dict.get("services", {})

        for svc_name, svc_cfg in services.items():
            if not isinstance(svc_cfg, dict):
                continue
            # Port checks
            ports = svc_cfg.get("ports", [])
            all_findings.extend(cls.audit_port_bindings(ports, service_name=svc_name, fail_closed=fail_closed))

            # Environment checks
            env = svc_cfg.get("environment", {})
            env_dict = {}
            if isinstance(env, list):
                for item in env:
                    if "=" in item:
                        k, v = item.split("=", 1)
                        env_dict[k] = v
            elif isinstance(env, dict):
                env_dict = env

            all_findings.extend(cls.audit_credentials(env_dict, fail_closed=fail_closed))

        return {
            "compliant": len(all_findings) == 0,
            "findings_count": len(all_findings),
            "findings": all_findings,
        }


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64url_decode(s: str) -> bytes:
    padding = 4 - (len(s) % 4)
    if padding != 4:
        s += "=" * padding
    return base64.urlsafe_b64decode(s)


class SessionSecretManager:
    """Manages versioned session signing keys with atomic rotation and instant invalidation."""

    def __init__(
        self,
        path: Optional[str | Path] = None,
        *,
        initial_secret: str,
        clock: Callable[[], float] = time.time,
    ):
        self.path = str(path) if path is not None else ":memory:"
        self.clock = clock

        if len(initial_secret) < MIN_SECRET_LEN or initial_secret.strip().lower() in BANNED_SECRETS:
            raise InsecureCredentialError(f"Initial session secret must be at least {MIN_SECRET_LEN} chars and not a known placeholder")

        self._secrets_cache: Dict[int, str] = {}

        with self._db() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS session_secret_versions (
                    version INTEGER PRIMARY KEY,
                    secret TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                """
            )
            row = db.execute("SELECT version, secret FROM session_secret_versions WHERE status = 'ACTIVE' ORDER BY version DESC LIMIT 1").fetchone()
            if row is None:
                now = int(self.clock())
                db.execute(
                    "INSERT INTO session_secret_versions (version, secret, status, created_at, revoked_at) VALUES (1, ?, 'ACTIVE', ?, NULL)",
                    (initial_secret, now),
                )
                self._secrets_cache[1] = initial_secret
            else:
                self._secrets_cache[row[0]] = row[1]

    def _db(self):
        db = sqlite3.connect(
            self.path, timeout=5, isolation_level=None, factory=ClosingConnection
        )
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @property
    def current_version(self) -> int:
        with self._db() as db:
            row = db.execute("SELECT version FROM session_secret_versions WHERE status = 'ACTIVE' ORDER BY version DESC LIMIT 1").fetchone()
            if row is None:
                raise RuntimeError("No active session secret configured")
            return row[0]

    def _get_secret_for_version(self, version: int) -> Tuple[Optional[str], Optional[str]]:
        """Returns (secret, status)."""
        if version in self._secrets_cache:
            with self._db() as db:
                row = db.execute("SELECT status FROM session_secret_versions WHERE version = ?", (version,)).fetchone()
                if row:
                    return self._secrets_cache[version], row[0]
        with self._db() as db:
            row = db.execute("SELECT secret, status FROM session_secret_versions WHERE version = ?", (version,)).fetchone()
            if row:
                self._secrets_cache[version] = row[0]
                return row[0], row[1]
        return None, None

    def sign_session(
        self,
        session_id: str,
        *,
        tenant_id: str = "default",
        agent_id: str = "agent-1",
        ttl_seconds: int = 3600,
    ) -> str:
        """Issues an HMAC-SHA256 signed session token bound to the current secret version."""
        now = int(self.clock())
        version = self.current_version
        secret, status = self._get_secret_for_version(version)
        if not secret or status != "ACTIVE":
            raise RuntimeError("Current session secret is not active")

        payload = {
            "sub": agent_id,
            "tid": tenant_id,
            "sid": session_id,
            "ver": version,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
        sig = hmac.new(secret.encode(), encoded_payload.encode(), hashlib.sha256).digest()
        encoded_sig = _b64url_encode(sig)
        return f"{encoded_payload}.{encoded_sig}"

    def verify_session(self, token: str) -> Dict[str, Any]:
        """Validates session token signature, expiration, and secret version status."""
        parts = token.split(".")
        if len(parts) != 2:
            raise InvalidSessionSecretError("Malformed session token")

        encoded_payload, encoded_sig = parts[0], parts[1]
        try:
            payload_bytes = _b64url_decode(encoded_payload)
            payload = json.loads(payload_bytes.decode())
            expected_sig = _b64url_decode(encoded_sig)
        except Exception:
            raise InvalidSessionSecretError("Invalid session token encoding")

        version = payload.get("ver")
        if not isinstance(version, int):
            raise InvalidSessionSecretError("Missing secret version in session token")

        secret, status = self._get_secret_for_version(version)
        if secret is None:
            raise InvalidSessionSecretError(f"Unknown session secret version: {version}")

        # Check rotation status
        if status != "ACTIVE":
            raise SessionExpiredByRotationError(
                f"Session token invalidated: signed with secret version {version} which has been revoked by rotation"
            )

        # Verify HMAC signature
        computed_sig = hmac.new(secret.encode(), encoded_payload.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(computed_sig, expected_sig):
            raise InvalidSessionSecretError("Session token signature verification failed")

        now = int(self.clock())
        if payload.get("exp", 0) <= now:
            raise SessionSecurityError("Session token has expired")

        return payload

    def rotate_secret(
        self,
        new_secret: str,
        *,
        invalidate_existing: bool = True,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> int:
        """Rotates the session secret. If invalidate_existing=True, all prior sessions fail closed."""
        if len(new_secret) < MIN_SECRET_LEN or new_secret.strip().lower() in BANNED_SECRETS:
            raise InsecureCredentialError(f"New session secret must be at least {MIN_SECRET_LEN} chars and not a known placeholder")

        now = int(self.clock())
        with self._db() as db:
            row = db.execute("SELECT COALESCE(MAX(version), 0) FROM session_secret_versions").fetchone()
            new_version = (row[0] if row else 0) + 1

            if invalidate_existing:
                # Invalidate all prior versions immediately
                db.execute(
                    "UPDATE session_secret_versions SET status = 'REVOKED', revoked_at = ? WHERE status = 'ACTIVE'",
                    (now,),
                )

            db.execute(
                "INSERT INTO session_secret_versions (version, secret, status, created_at, revoked_at) VALUES (?, ?, 'ACTIVE', ?, NULL)",
                (new_version, new_secret, now),
            )

        self._secrets_cache[new_version] = new_secret

        if audit is not None:
            audit({
                "outcome": "session_secret_rotated",
                "new_version": new_version,
                "invalidated_prior_sessions": invalidate_existing,
                "rotated_at": now,
            })

        return new_version

    def list_versions(self) -> List[Dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT version, status, created_at, revoked_at FROM session_secret_versions ORDER BY version ASC").fetchall()
        return [
            {"version": r[0], "status": r[1], "created_at": r[2], "revoked_at": r[3]}
            for r in rows
        ]

