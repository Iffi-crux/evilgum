"""Allowlisted audit schema for decisions that see tool arguments (EG-05).

Enforcement needs argument values (an action read from the arguments, the
resource coordinates a policy binds, a resource URI). Reporting does not. This
module is the one place that turns such a decision into audit data, and it
keeps reporting data apart from enforcement data:

* Field names, typed reason codes and policy vocabulary are recorded. These come
  from the operator's configuration (binding names, rule action lists, approved
  resource and prompt pins), never from a caller.
* Values a caller chose are never recorded. Where an operator needs correlation
  ("was it the same account both times?") they appear as an opaque reference:
  ``ref:`` + HMAC-SHA256(workspace key, tenant, value), truncated to 128 bits.
  The key is per workspace (one gateway data directory), so references do not
  correlate across workspaces; the tenant is part of the input, so they do not
  correlate across tenants of one gateway.
* Reason text is kept only when it is on the allowlist below (or names a policy
  field path, which is configuration); anything else is reduced to a code.

Key: ``AUDIT_REFERENCE_KEY_FILE`` when set, otherwise ``audit-reference.key``
beside the audit log, created on first use (32 random bytes, mode 0600). The key
is not needed to verify the audit chain. Without a usable key no reference is
written (field names only; ``"refs": "unavailable"``), so a key problem can
never put a value into the log. In-memory audit sinks without a path (tests,
embedded use) get a per-process key and ``eref:`` references, which do not
survive a restart.

Nothing here rewrites stored records: records written before this schema keep
their original content, and the hash chain is unchanged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
from typing import Any, Callable, Mapping, Optional

logger = logging.getLogger("gateway.audit_schema")

REFERENCE_KEY_ENV = "AUDIT_REFERENCE_KEY_FILE"
REFERENCE_KEY_NAME = "audit-reference.key"
REF_PREFIX = "ref:"
EPHEMERAL_PREFIX = "eref:"
DECISION_SCHEMA = "evilgum.audit.decision/1"
_DOMAIN = b"evilgum-audit-reference/1"

# Every key an action-decision detail may carry.
DECISION_DETAIL_FIELDS = frozenset({
    "schema", "reason_code", "reason", "action", "action_ref",
    "resource_fields", "resource_refs", "refs", "policy_version",
})

# The fixed reasons ActionPolicyEngine.authorize() returns, as stable codes.
REASON_CODES = {
    "action policy disabled": "policy_disabled",
    "tool arguments must be an object": "arguments_not_object",
    "tool has no action-policy binding": "tool_unbound",
    "explicit deny rule matched": "explicit_deny",
    "no exact action/resource grant matched": "no_grant",
    "allow rule matched": "allow_rule",
    "engagement scope denied": "engagement_scope_denied",
    "CI target denied": "ci_target_denied",
    "transaction workflow denied": "transaction_denied",
}
# Binding errors name the configured field path (configuration, not a value).
_POLICY_FIELD_REASON = re.compile(
    r"missing policy field '[^'\x00-\x1f]{1,256}'"
    r"|policy field '[^'\x00-\x1f]{1,256}' (?:must be a scalar|is empty or too long)")


def reason_fields(reason: Any) -> dict:
    """The reason as a typed code, plus its text only when the text is allowlisted."""
    if isinstance(reason, str):
        code = REASON_CODES.get(reason)
        if code is not None:
            return {"reason_code": code, "reason": reason}
        if _POLICY_FIELD_REASON.fullmatch(reason):
            return {"reason_code": "binding_field_invalid", "reason": reason}
    return {"reason_code": "unspecified"}


def _bytes(value: Any) -> bytes:
    return value.encode("utf-8", "surrogatepass") if isinstance(value, str) else repr(value).encode("utf-8")


def _parse_key(data: bytes) -> bytes:
    text = data.strip()
    if len(text) >= 32 and len(text) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", text):
        return bytes.fromhex(text.decode("ascii"))
    return text


class AuditReferences:
    """Opaque, keyed, tenant-scoped references for values that must not be stored."""

    def __init__(self, key: bytes, *, durable: bool = True):
        if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
            raise ValueError("audit reference key must be at least 16 bytes")
        self._key = bytes(key)
        self.durable = durable

    def ref(self, tenant: Any, value: Any) -> str:
        message = b"\x00".join((_DOMAIN, _bytes(tenant or ""), _bytes(value)))
        digest = hmac.new(self._key, message, hashlib.sha256).hexdigest()[:32]
        return (REF_PREFIX if self.durable else EPHEMERAL_PREFIX) + digest

    def bind(self, tenant: Any) -> Callable[[Any], str]:
        return lambda value: self.ref(tenant, value)

    @classmethod
    def from_file(cls, path: str) -> "AuditReferences":
        """Load the key, creating it (0600, never overwriting) when it does not exist."""
        try:
            with open(path, "rb") as source:
                return cls(_parse_key(source.read()))
        except FileNotFoundError:
            pass
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        temporary = os.path.join(directory, ".%s.%s.tmp" % (os.path.basename(path), secrets.token_hex(8)))
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "wb") as sink:
                sink.write(secrets.token_bytes(32).hex().encode("ascii") + b"\n")
                sink.flush()
                os.fsync(sink.fileno())
            try:
                os.link(temporary, path)      # atomic and exclusive: a concurrent creator wins once
            except FileExistsError:
                pass
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
        with open(path, "rb") as source:
            return cls(_parse_key(source.read()))


_CACHE: dict = {}
_CACHE_LOCK = threading.Lock()
_EPHEMERAL = AuditReferences(secrets.token_bytes(32), durable=False)


def references_for(audit: Any) -> Optional[AuditReferences]:
    """The reference key for an audit sink; None when no usable key exists (no references then)."""
    if audit is None:
        return None
    key_path = os.environ.get(REFERENCE_KEY_ENV)
    if not key_path:
        path = getattr(audit, "path", None)
        if not isinstance(path, str) or not path:
            return _EPHEMERAL
        key_path = os.path.join(os.path.dirname(os.path.abspath(path)), REFERENCE_KEY_NAME)
    with _CACHE_LOCK:
        refs = _CACHE.get(key_path)
        if refs is None:
            try:
                refs = AuditReferences.from_file(key_path)
            except Exception as exc:
                logger.error("audit reference key unavailable (%s); recording field names only",
                             exc.__class__.__name__)
                return None
            _CACHE[key_path] = refs
    return refs


def known_actions(policy: Any, tool: str) -> frozenset:
    """Action names the operator's policy itself contains: safe to record verbatim."""
    if policy is None:
        return frozenset()
    names = set()
    binding = (getattr(policy, "bindings", None) or {}).get(tool)
    if isinstance(binding, Mapping) and isinstance(binding.get("static_action"), str):
        names.add(binding["static_action"])
    for rule in getattr(policy, "rules", None) or ():
        if isinstance(rule, Mapping):
            names.update(p for p in rule.get("actions", ()) or () if isinstance(p, str))
    return frozenset(names)


def render_decision(decision: Any, reference: Optional[Callable[[Any], str]] = None,
                    known: frozenset = frozenset()) -> str:
    """The allowlisted JSON detail of an ActionDecision. Never contains a bound value."""
    detail = {"schema": DECISION_SCHEMA, **reason_fields(decision.reason),
              "policy_version": str(decision.policy_version)[:128],
              "resource_fields": sorted(str(name) for name, _ in decision.resources)}
    unreferenced = False
    if decision.action:
        if decision.action in known:
            detail["action"] = decision.action
        elif reference is not None:
            detail["action_ref"] = reference(decision.action)
        else:
            unreferenced = True
    if decision.resources:
        if reference is not None:
            detail["resource_refs"] = {str(name): reference(value) for name, value in decision.resources}
        else:
            unreferenced = True
    if unreferenced:
        detail["refs"] = "unavailable"
    return json.dumps(detail, sort_keys=True, separators=(",", ":"))


def decision_detail(policy: Any, tool: str, decision: Any, tenant: Any, audit: Any) -> str:
    """Audit detail for a decision, with references keyed for this workspace and tenant."""
    refs = references_for(audit)
    return decision.audit_detail(reference=refs.bind(tenant) if refs is not None else None,
                                 known_actions=known_actions(policy, tool))


def report_action(policy: Any, tool: str, action: Optional[str], tenant: Any, audit: Any) -> Optional[str]:
    """What a report may show for an action: the name when the policy names it, else a reference."""
    if action is None:
        return None
    if action in known_actions(policy, tool):
        return action
    refs = references_for(audit)
    return refs.ref(tenant, action) if refs is not None else None


def reference_text(audit: Any, tenant: Any, value: Any) -> str:
    """A reference for a free-text detail field (resource URI, prompt name)."""
    refs = references_for(audit)
    return refs.ref(tenant, value) if refs is not None else "[unreferenced]"


# ---- terminal outcomes (EG-16) ------------------------------------------------
# Every audited gateway request ends with exactly one record that carries
# ``final`` (one of TERMINAL_CLASSES) and the request's ``correlation_id``.
# Intermediate records (forward_intent, allow_action, inventory_*, shadow
# would_deny_*) share the correlation id but are never terminal, so reports can
# count decisions without counting a request twice or counting intent alone.
TERMINAL_CLASSES = ("allow", "deny", "refused", "error")
TERMINAL_RECORD = "request_outcome"
# Typed, value-free reasons for terminal records the gateway writes itself.
TERMINAL_REASON_CODES = frozenset({
    "completed", "accepted", "rejected", "invalid_request", "payload_too_large", "rate_limited",
    "unauthorized", "dependency_unavailable", "audit_unavailable", "runtime_authorization_denied",
    "runtime_storage_unavailable", "runtime_security_unavailable", "project_trust_changed",
    "mode_policy_changed", "protection_storage_unavailable", "output_provenance_unavailable",
    "workload_revoked", "inventory_unavailable", "upstream_outcome_unknown", "upstream_unreachable",
    "outcome_storage_unavailable", "outcome_unverified", "output_provenance_failed",
    "internal_error", "unspecified",
    # EG-24: a high-impact pin older than its maximum age that could not be refreshed.
    "schema_pin_stale", "schema_refresh_unavailable",
    # EG-25: experimental stateful upstream session outcomes.
    "upstream_session_unavailable", "upstream_session_ambiguous", "upstream_session_closed",
    "upstream_session_not_created", "upstream_session_cleanup_pending", "upstream_session_expired",
    # EG-07: refused under an emergency stop, or the stop store could not be read.
    "emergency_stop", "emergency_stop_unavailable",
})
_GATEWAY_ANSWERED = frozenset({"allow", "protocol_discovery", "protocol_initialize_bridge",
                               "protocol_initialized_bridge"})
_ERRORS = frozenset({"response_error", "post_dispatch_error"})


def terminal_class(outcome: Any) -> Optional[str]:
    """The terminal class of a decision record, or None for intermediate records.

    Shadow-mode ``would_deny_*`` records are observations, not outcomes."""
    if not isinstance(outcome, str):
        return None
    if outcome in _GATEWAY_ANSWERED:
        return "allow"
    if outcome in _ERRORS:
        return "error"
    if outcome.startswith("deny_"):
        return "deny"
    return None


def terminal_reason(reason: Any) -> str:
    return reason if isinstance(reason, str) and reason in TERMINAL_REASON_CODES else "unspecified"


def record_final(event: Any) -> Optional[str]:
    """The terminal class of a stored audit event (report side).

    Records written since EG-16 say so explicitly (``final``). Older records,
    written before correlation existed, fall back to their outcome name."""
    if not isinstance(event, Mapping):
        return None
    final = event.get("final")
    if final in TERMINAL_CLASSES:
        return final
    if "correlation_id" in event:
        return None
    return terminal_class(event.get("outcome"))


# ---- provider outcomes (EG-17) ------------------------------------------------
# A provider answer is not proof of an effect. Runtime-security intents record
# ACCEPTED (answered, unproven), COMPLETED (a verified signed receipt) and UNKNOWN
# (failed, timed out or overdue) as distinct states; see interceptor.outcomes.
# The scheduled reconciliation writes these records. They are never terminal
# (terminal_class returns None for them): they describe an intent, not a request.
PROVIDER_OUTCOME_RECORDS = ("outcome_overdue", "outcome_reconciled", "outcome_evidence_rejected")
PROVIDER_OUTCOME_REASON_CODES = frozenset({"receipt_overdue", "intent_stale", "signed_evidence", "evidence_rejected"})
