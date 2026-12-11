"""Gateway Bypass Prevention and Adapter-Only Credentials (ASK-019).

Enforces strict adapter-side credential isolation, scans for direct hardcoded
provider API keys in request arguments/headers, and rejects direct unmediated
calls to downstream adapters, recording tamper-evident bypass evidence.
"""
from __future__ import annotations

import re
import uuid
from typing import Any, Callable, Dict, List, Optional

from interceptor.coverage import GatewayAttestor, GatewayIntent, CoverageLedger


# High-confidence regex patterns for raw provider API credentials
KEY_PATTERNS = [
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9_]{30,255}")),
    ("github_fine_grained", re.compile(r"github_pat_[A-Za-z0-9_]{50,255}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("openai_api_key", re.compile(r"sk-[A-Za-z0-9_-]{20,255}")),
    ("generic_bearer_secret", re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{32,}")),
]


class DirectKeyProhibitedError(Exception):
    """Raised when a direct provider API key is detected in tool arguments or headers."""


class AdapterBypassError(Exception):
    """Raised when an adapter is invoked directly without valid gateway attestation."""


class DirectKeyScanner:
    """Scans incoming request payloads for hardcoded developer API keys."""

    @staticmethod
    def scan_data(data: Any) -> List[str]:
        findings: List[str] = []

        def _walk(obj: Any):
            if isinstance(obj, str):
                for label, pattern in KEY_PATTERNS:
                    if pattern.search(obj):
                        findings.append(label)
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    if any(sub in k.lower() for sub in ("token", "secret", "key", "password")):
                        if isinstance(v, str) and len(v) >= 16:
                            findings.append(f"sensitive_field:{k}")
                    _walk(v)
            elif isinstance(obj, (list, tuple, set)):
                for item in obj:
                    _walk(item)

        _walk(data)
        return list(set(findings))

    @classmethod
    def enforce_no_direct_keys(cls, data: Any) -> None:
        findings = cls.scan_data(data)
        if findings:
            raise DirectKeyProhibitedError(
                f"Direct provider credential detected in request ({findings[0]}); hardcoded keys prohibited"
            )


class AdapterCredentialStore:
    """Strictly isolates provider credentials inside adapter memory."""

    def __init__(self, action_credentials: Dict[str, str]):
        if not isinstance(action_credentials, dict) or not action_credentials:
            raise ValueError("action_credentials must be a non-empty mapping")
        for action, token in action_credentials.items():
            if not isinstance(action, str) or not action:
                raise ValueError("invalid credential action coordinate")
            if not isinstance(token, str) or len(token) < 16:
                raise ValueError(f"credential for action '{action}' must be a secure token")
        self._tokens = dict(action_credentials)

    def get_credential(self, action: str) -> str:
        if action not in self._tokens:
            raise ValueError(f"no credential configured for action '{action}'")
        return self._tokens[action]

    def __repr__(self) -> str:
        return f"<AdapterCredentialStore: {len(self._tokens)} actions configured [REDACTED]>"

    def __str__(self) -> str:
        return repr(self)


class BypassEnforcer:
    """Enforces that adapter invocations carry valid, non-bypassed gateway attestations."""

    def __init__(
        self,
        attestor: GatewayAttestor,
        ledger: CoverageLedger,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.attestor = attestor
        self.ledger = ledger
        self.audit = audit

    def enforce_call(
        self,
        *,
        provider: str,
        tenant: str,
        agent: str,
        tool: str,
        action: str,
        resources: Dict[str, str],
        arguments: Optional[Dict[str, Any]] = None,
        attestation: Optional[str] = None,
        event_id: Optional[str] = None,
    ) -> GatewayIntent:
        event_id = event_id or str(uuid.uuid4())

        # 1. Attempted direct bypass (no attestation presented)
        if not attestation:
            self.ledger.observe_provider_call(
                provider=provider,
                event_id=event_id,
                tenant=tenant,
                tool=tool,
                action=action,
                resources=resources,
                attestation=None,
                agent=agent,
                arguments=arguments,
            )
            if self.audit is not None:
                self.audit({
                    "outcome": "gateway_bypass_attempt",
                    "severity": "CRITICAL",
                    "provider": provider,
                    "tenant": tenant,
                    "agent": agent,
                    "tool": tool,
                    "action": action,
                    "event_id": event_id,
                    "reason": "Direct call without gateway attestation",
                })
            raise AdapterBypassError("Direct unmediated call rejected (403); valid gateway attestation required")

        # 2. Attestation presented; verify and record coverage
        event = self.ledger.observe_provider_call(
            provider=provider,
            event_id=event_id,
            tenant=tenant,
            tool=tool,
            action=action,
            resources=resources,
            attestation=attestation,
            agent=agent,
            arguments=arguments,
        )

        if event["coverage"] != "PROTECTED":
            if self.audit is not None:
                self.audit({
                    "outcome": "invalid_attestation_bypass_attempt",
                    "severity": "CRITICAL",
                    "provider": provider,
                    "tenant": tenant,
                    "agent": agent,
                    "tool": tool,
                    "action": action,
                    "coverage": event["coverage"],
                    "reason": event["reason"],
                })
            raise AdapterBypassError(f"Attestation rejected ({event['coverage']}): {event['reason']}")

        # Return verified intent
        return self.attestor.verify(attestation)

