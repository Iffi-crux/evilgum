"""
Hardened MCP interceptor pipeline (V6).

Closes, in this one file's control flow:
  AG-02  batch arrays / non-tools-call envelopes are normalized and every element
         runs the FULL pipeline; any policy denial fails the whole request closed.
  AG-03  upstream mTLS verifies the server cert (verify=CA bundle), never verify=False.
  AG-06  request body is capped on BYTES READ from the stream, so a chunked body
         with no Content-Length cannot bypass the limit.
  AG-07  schema-lock enforces by default with real hashing (see schema_lock.py).
  AG-13  alert tasks are referenced so they aren't garbage-collected mid-send.

Built via create_app(cfg, deps) so the adversarial test suite can inject fakes for
Redis, upstream, RBAC and the PII analyzer without external services.
"""
from __future__ import annotations

import asyncio
import contextvars
import inspect
import json
import logging
import secrets
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional

import time

from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from interceptor.config import PolicyConfig
from interceptor.auth import JwtVerifier, Principal, AuthError, require_admin
from interceptor.taint import TaintEngine, TaintLevel
from interceptor.containment import private_scope
from interceptor import audit_schema
from interceptor import emergency_stop, grants
from interceptor.rbac import RbacEngine
from interceptor.rate_limiter import RedisTokenBucketRateLimiter
from interceptor.schema_lock import SchemaLock
from interceptor.egress_guard import EgressGuard
from interceptor.mcp_transport import MODERN_VERSION as _MODERN_MCP
from interceptor.mcp_transport import (validate_headers, validate_message, forward_json,
                                       LIST_METHODS, RESOURCE_PROMPT_METHODS)
from mesh.semantic_waf import SemanticWaf
from mesh.sidecar import MacaroonEvaluator, SecurityError

logger = logging.getLogger("gateway.proxy")

# JSON-RPC error codes
E_PARSE = -32700
E_INVALID = -32600
E_RATE = -32005
E_RBAC = -32003
E_TAINT = -32001
E_SCHEMA = -32002
E_WAF = -32000
E_MACAROON = -32004
E_UPSTREAM = -32603
E_ACTION = -32006


# AG-19: only known JSON-RPC / MCP methods are mediated; anything else fails closed.
# Read-only resources/prompts are mediated by approval pins; subscriptions,
# sampling, elicitation and other server-initiated requests stay denied.
KNOWN_METHODS = {
    "initialize", "ping", "tools/list", "tools/call",
    "notifications/initialized", "notifications/cancelled",
} | RESOURCE_PROMPT_METHODS

# Requests whose results are data from the upstream: taint sources, always.
SOURCE_READ_METHODS = frozenset({"resources/read", "prompts/get"})
MAX_READ_CONTENTS = 100
MAX_PROMPT_MESSAGES = 100


def _approved_features(deps) -> Dict[str, bool]:
    capabilities = getattr(deps.schema_lock, "capabilities", None)
    try:
        return capabilities() if callable(capabilities) else {}
    except Exception:
        return {}


def _read_target(element) -> Any:
    params = _params(element)
    return params.get("uri") if element.get("method") == "resources/read" else params.get("name")


class AuthorizationUnavailable(Exception):
    """The role store failed after dispatch; the response is withheld (503)."""


def fault(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


@dataclass
class Deps:
    verifier: JwtVerifier
    taint: TaintEngine
    rbac: RbacEngine
    rate_limiter: RedisTokenBucketRateLimiter
    waf: SemanticWaf
    schema_lock: SchemaLock
    egress: EgressGuard
    http_client: Any                       # object with async .post(url, json=...)
    macaroon: Optional[MacaroonEvaluator] = None
    alert_hook: Optional[Callable[[str, str], Awaitable[None]]] = None
    admin_router: Any = None
    role_invalidate: Optional[Callable[[str], None]] = None
    audit: Any = None                          # AuditLog instance (tamper-evident log)
    metrics: Any = None                        # MetricsCollector (optional)
    readiness_check: Any = None
    action_policy: Any = None
    runtime_security: Any = None
    identity_registry: Any = None
    audit_governance: Any = None
    safe_fetch: Any = None
    output_provenance: Any = None
    mode_policy: Any = None
    inventory: Any = None
    workloads: Any = None
    project_trust: Any = None
    revocation_coordinator: Any = None
    upstream_sessions: Any = None  # experimental; not constructed by production
    protections: Any = None  # interceptor.protection_packs.Protections (opt-in packs)


class _RequestAudit:
    """Per-request audit correlation (EG-16): one id for every record of the
    request, and exactly one record marked ``final``."""
    __slots__ = ("correlation_id", "final", "intent", "dispatched", "pending")

    def __init__(self):
        self.correlation_id = secrets.token_hex(16)
        self.final = None          # terminal class once a terminal record is durable
        self.intent = False        # forward_intent is durable
        self.dispatched = False    # the upstream call has started
        self.pending = None        # (final, reason_code) for a refusal without its own record


_REQUEST_AUDIT: contextvars.ContextVar = contextvars.ContextVar("evilgum_request_audit", default=None)


def _correlate(event: Dict[str, Any]) -> Dict[str, Any]:
    """Attach the request's correlation id and, for the first terminal decision,
    its ``final`` class. The caller marks the request final once the append is durable."""
    state = _REQUEST_AUDIT.get()
    if state is None or not isinstance(event, dict):
        return event
    event = dict(event)
    event.setdefault("correlation_id", state.correlation_id)
    if state.final is None and "final" not in event:
        final = audit_schema.terminal_class(event.get("outcome"))
        if final is not None:
            event["final"] = final
    elif state.final is not None:
        event.pop("final", None)   # a request has exactly one terminal record
    return event


def _settled(event: Dict[str, Any]) -> None:
    state = _REQUEST_AUDIT.get()
    if state is None or not isinstance(event, dict):
        return
    if event.get("final") is not None and state.final is None:
        state.final = event["final"]
    if event.get("outcome") == "forward_intent":
        state.intent = True


def _refused(final: str, reason: str, response):
    """Name the typed outcome of a refusal that writes no record of its own."""
    state = _REQUEST_AUDIT.get()
    if state is not None and state.pending is None:
        state.pending = (final, audit_schema.terminal_reason(reason))
    return response


def _response_outcome(response, state) -> tuple:
    """Typed terminal outcome of a response that no decision record settled."""
    if state.pending is not None:
        return state.pending
    status = getattr(response, "status_code", 500)
    body = None
    raw = getattr(response, "body", b"")
    if raw:
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            body = None
    errored = isinstance(body, dict) and "error" in body or isinstance(body, list) and any(
        isinstance(item, dict) and "error" in item for item in body)
    if status in (401, 403):
        return "deny", "unauthorized"
    if status == 413:
        return "refused", "payload_too_large"
    if status == 429:
        return "refused", "rate_limited"
    if status >= 500:
        return ("error", "upstream_outcome_unknown") if state.dispatched else ("refused", "dependency_unavailable")
    if status >= 400:
        return "refused", "invalid_request"
    if errored:
        return ("error", "rejected") if state.dispatched else ("refused", "rejected")
    return "allow", ("completed" if status == 200 else "accepted")


async def _audit_durable(audit, event) -> None:
    """Durable audit append without blocking the event loop: returns once this
    record is fsynced (group commit). Falls back to the synchronous durable
    append for audit implementations without append_async."""
    event = _correlate(event)
    await _audit_append(audit, event)
    _settled(event)


async def _audit_append(audit, event) -> None:
    append_async = getattr(audit, "append_async", None)
    if append_async is not None and inspect.iscoroutinefunction(append_async):
        await append_async(event)
    else:
        audit.append(event)


async def _read_capped_body(request: Request, max_bytes: int) -> bytes:
    size, chunks = 0, []
    async for chunk in request.stream():
        size += len(chunk)
        if size > max_bytes:
            raise HTTPException(status_code=413, detail="Payload Too Large")
        chunks.append(chunk)
    return b"".join(chunks)


def _is_valid_envelope(obj: Any) -> bool:
    return (isinstance(obj, dict) and obj.get("jsonrpc") == "2.0"
            and isinstance(obj.get("method"), str))


def _params(el: Any) -> Dict[str, Any]:
    """Safely extract params as a dict — malformed clients may send a list/str/null (fuzz-hardened)."""
    p = el.get("params") if isinstance(el, dict) else None
    return p if isinstance(p, dict) else {}


def _args(params: Dict[str, Any]) -> Any:
    return params.get("arguments", {})


async def _identity_authorize(registry, principal) -> None:
    """Identity lifecycle check without blocking the event loop on SQLite."""
    authorize_async = getattr(registry, "authorize_async", None)
    if authorize_async is not None:
        await authorize_async(principal.tenant_id, principal.agent_id, principal.issued_at)
    else:
        registry.authorize(principal.tenant_id, principal.agent_id, principal.issued_at)


async def _waf_ingress(waf, arguments, skip: frozenset = frozenset()) -> Optional[str]:
    """Ingress inspection runs on the WAF's bounded inspection pool when it has one.

    ``skip``: rule categories the action policy exempts for this exact tool."""
    if skip:
        inspect_async = getattr(waf, "inspect_ingress_async", None)
        if inspect_async is not None:
            return await inspect_async(arguments, skip)
        return waf.inspect_ingress(arguments, skip)
    inspect_async = getattr(waf, "inspect_ingress_async", None)
    if inspect_async is not None:
        return await inspect_async(arguments)
    return waf.inspect_ingress(arguments)


def create_app(cfg: PolicyConfig, deps: Deps, lifespan=None) -> FastAPI:
    from interceptor.oauth_resource import (
        bearer_challenge, metadata_path, protected_resource_metadata,
        validate_oauth_config,
    )
    validate_oauth_config(cfg)
    if deps.upstream_sessions is not None and cfg.mcp_upstream_protocol_version != '2025-11-25':
        raise ValueError('Experimental upstream sessions require MCP 2025-11-25')
    from interceptor.config import validate_pin_max_age
    PIN_MAX_AGE = validate_pin_max_age(getattr(cfg, "schema_pin_max_age_seconds", 300.0))  # EG-24
    if cfg.enforcement_mode not in {"enforce", "shadow", "off"}:
        raise ValueError("Unknown gateway enforcement mode")
    if deps.mode_policy is not None:
        deps.mode_policy.check(cfg, deps)
    app = FastAPI(title="MCP Interceptor (V6 Hardened)", version="6.0.0", lifespan=lifespan)
    app.state.cfg = cfg
    app.state.deps = deps
    app.state.rbac = deps.rbac
    _alert_tasks: set = set()
    SHADOW = cfg.enforcement_mode == "shadow"   # record would-blocks, never block
    OFF = cfg.enforcement_mode == "off"         # transparent passthrough (incident escape hatch)
    if deps.output_provenance is not None and (SHADOW or OFF or not cfg.audit_required or deps.audit is None or not cfg.default_deny_unclassified_sinks):
        raise ValueError("Output provenance requires enforcement and required audit")
    if deps.inventory is not None and (OFF or not cfg.audit_required or deps.audit is None):
        raise ValueError("Inventory requires audit and enforce/shadow mode")
    if deps.workloads is not None and (SHADOW or OFF or not cfg.audit_required or deps.audit is None
            or deps.action_policy is None or not deps.action_policy.enabled):
        raise ValueError("Workload policy requires enforce mode, enabled action policy and required audit")

    if cfg.oauth_protected_resource_enabled:
        async def oauth_resource_metadata():
            return JSONResponse(
                protected_resource_metadata(cfg),
                headers={"Cache-Control": "public, max-age=300"},
            )
        app.add_api_route(
            metadata_path(cfg.oauth_resource_uri), oauth_resource_metadata,
            methods=["GET"], include_in_schema=False,
        )

    def record(outcome: str, principal, tool, code, detail: str = "") -> None:
        # In shadow mode a policy denial is recorded as "would_<outcome>" so a
        # team can measure impact before turning enforcement on.
        eff = ("would_" + outcome) if (SHADOW and outcome.startswith("deny")) else outcome
        if deps.audit is not None:
            try:
                event = _correlate({"outcome": eff,
                                   "tenant": getattr(principal, "tenant_id", None),
                                   "agent": getattr(principal, "agent_id", None),
                                   "session": getattr(principal, "session_id", None),
                                   "tool": tool, "code": code, "detail": detail,
                                   **({"actor": principal.actor} if getattr(principal, "actor", "") else {})})
                deps.audit.append(event)
                _settled(event)
            except Exception:
                logger.error("audit append failed")
                if deps.mode_policy is not None:
                    raise
        if deps.metrics is not None:
            try:
                deps.metrics.decision(eff)
            except Exception:
                pass

    async def arecord(outcome: str, principal, tool, code, detail: str = "", reason_code: Optional[str] = None) -> None:
        """record() for the event loop: the durable fsync runs on a worker thread
        (group commit) instead of blocking every other request while it waits.
        ``reason_code`` (a TERMINAL_REASON_CODES value) types a terminal denial."""
        eff = ("would_" + outcome) if (SHADOW and outcome.startswith("deny")) else outcome
        if deps.audit is not None:
            try:
                await _audit_durable(deps.audit, {"outcome": eff,
                                   "tenant": getattr(principal, "tenant_id", None),
                                   "agent": getattr(principal, "agent_id", None),
                                   "session": getattr(principal, "session_id", None),
                                   "tool": tool, "code": code, "detail": detail,
                                   **({"reason_code": audit_schema.terminal_reason(reason_code)} if reason_code else {}),
                                   **({"actor": principal.actor} if getattr(principal, "actor", "") else {})})
            except Exception:
                logger.error("audit append failed")
                if deps.mode_policy is not None:
                    raise
        if deps.metrics is not None:
            try:
                deps.metrics.decision(eff)
            except Exception:
                pass

    # Backward-compatible alias used by a few call sites.
    audit = record

    def blocks(fault_dict):
        """A policy denial blocks only in enforce mode; in shadow/off it's recorded but let through."""
        return None if (SHADOW or OFF) else fault_dict

    def dispatch_alert(kind: str, details: str) -> None:
        if deps.alert_hook is None:
            return
        task = asyncio.create_task(deps.alert_hook(kind, details))
        _alert_tasks.add(task)                      # hold a reference (AG-13)
        task.add_done_callback(_alert_tasks.discard)

    async def current_principal(request: Request) -> Principal:
        oauth_request = cfg.oauth_protected_resource_enabled and request.url.path == "/mcp"
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            headers = ({"WWW-Authenticate": bearer_challenge(
                cfg, scopes=cfg.oauth_base_scopes)} if oauth_request else None)
            raise HTTPException(status_code=401, detail="missing bearer token", headers=headers)
        try:
            verify_async = getattr(deps.verifier, "verify_async", None)
            principal = (await verify_async(header[7:].strip()) if verify_async is not None
                         else deps.verifier.verify(header[7:].strip()))
        except AuthError as e:
            headers = ({"WWW-Authenticate": bearer_challenge(
                cfg, error="invalid_token", scopes=cfg.oauth_base_scopes)} if oauth_request else None)
            raise HTTPException(status_code=401, detail=str(e), headers=headers)
        if deps.identity_registry is not None:
            try:
                await _identity_authorize(deps.identity_registry, principal)
            except Exception as exc:
                from interceptor.identity_registry import IdentityDisabled
                if isinstance(exc, IdentityDisabled):
                    headers = ({"WWW-Authenticate": bearer_challenge(
                        cfg, error="invalid_token", scopes=cfg.oauth_base_scopes)} if oauth_request else None)
                    raise HTTPException(status_code=401, detail=str(exc), headers=headers)
                logger.error("identity lifecycle store unavailable, failing closed: %s", exc)
                raise HTTPException(status_code=503, detail="identity lifecycle unavailable")
        if deps.revocation_coordinator is not None:
            try:
                session_id = getattr(principal, "session_id", None)
                deps.revocation_coordinator.check_revocation(
                    principal.tenant_id, agent=principal.agent_id, session_id=session_id
                )
            except Exception as exc:
                from interceptor.revocation import RevocationActive
                if isinstance(exc, RevocationActive):
                    headers = ({"WWW-Authenticate": bearer_challenge(
                        cfg, error="invalid_token", scopes=cfg.oauth_base_scopes)} if oauth_request else None)
                    raise HTTPException(status_code=401, detail=str(exc), headers=headers)
                logger.error("revocation coordinator unavailable, failing closed: %s", exc)
                raise HTTPException(status_code=503, detail="revocation coordinator unavailable")
        if deps.workloads is not None and not request.url.path.startswith('/admin'):
            enforce_workload(principal)
        if oauth_request:
            missing = set(cfg.oauth_base_scopes) - set(principal.scopes)
            if missing:
                raise HTTPException(status_code=403, detail="insufficient OAuth scope", headers={
                    "WWW-Authenticate": bearer_challenge(
                        cfg, error="insufficient_scope", scopes=cfg.oauth_base_scopes)
                })
        return principal

    def enforce_workload(principal, tool=None, arguments=None):
        from interceptor.workload_policy import WorkloadDenied
        try:
            if (cfg.enforcement_mode != 'enforce' or not cfg.audit_required or deps.audit is None
                    or deps.action_policy is None or not deps.action_policy.enabled):
                raise RuntimeError('Workload enforcement unavailable')
            if tool is None:
                binding = deps.workloads.authenticate(principal)
            else:
                decision = deps.action_policy.authorize(principal.tenant_id, principal.agent_id, tool, arguments,
                                                         identity=principal.identity)
                binding = deps.workloads.authorize(principal, tool, decision)
            deps.audit.append({'outcome': 'workload_identity' if tool is None else 'workload_action_authorized',
                'tenant': principal.tenant_id, 'agent': principal.agent_id,
                'workload': binding['workload'], 'role': binding['role'], 'epoch': binding['epoch'],
                'policy_sha256': deps.workloads.digest})
        except WorkloadDenied:
            try:
                deps.audit.append({'outcome': 'deny_workload', 'tenant': principal.tenant_id,
                                   'agent': principal.agent_id})
            except Exception:
                raise HTTPException(503, 'Workload audit unavailable')
            raise HTTPException(403, 'Workload authorization denied')
        except Exception:
            raise HTTPException(503, 'Workload enforcement unavailable')

    def enforce_oauth_tool_scope(principal: Principal, tool_name: str) -> None:
        if not cfg.oauth_protected_resource_enabled:
            return
        required = set(cfg.oauth_base_scopes) | set(cfg.oauth_tool_scopes.get(tool_name, set()))
        if required <= set(principal.scopes):
            return
        record("deny_scope", principal, tool_name, E_RBAC, "required OAuth scopes missing")
        raise HTTPException(status_code=403, detail="insufficient OAuth scope", headers={
            "WWW-Authenticate": bearer_challenge(
                cfg, error="insufficient_scope", scopes=required)
        })

    def workload_tool_denial(principal, element):
        try:
            enforce_workload(principal, _params(element).get('name', ''), _params(element).get('arguments', {}))
        except HTTPException as exc:
            # An authenticated caller's action denial is a JSON-RPC fault, so
            # the MCP SDK can continue using the session for authorized tools.
            return JSONResponse(fault(element.get('id'), E_ACTION, exc.detail),
                status_code=200 if exc.status_code == 403 else exc.status_code)
        return None

    @app.post("/security/delegations/exchange", include_in_schema=False)
    async def exchange_delegation(
            request: Request, principal: Principal = Depends(current_principal)):
        """Let an authenticated current actor attenuate its registered token."""
        if not principal.has_scope(cfg.delegation_exchange_scope):
            raise HTTPException(status_code=403, detail="delegation exchange scope required")
        if deps.runtime_security is None or deps.audit is None:
            raise HTTPException(status_code=503, detail="delegation security unavailable")
        parent_token = request.headers.get("x-evilgum-delegation", "")
        if not parent_token:
            raise HTTPException(status_code=403, detail="delegation exchange denied")
        try:
            raw = await _read_capped_body(request, 16_384)
            data = json.loads(raw)
            required = {"subject", "session_id", "capabilities"}
            optional = {"ttl_seconds"}
            if (not isinstance(data, dict) or not required <= set(data)
                    or set(data) - required - optional):
                raise ValueError
            subject, child_session = data["subject"], data["session_id"]
            capabilities = data["capabilities"]
            ttl = data.get("ttl_seconds", 300)
            if (not isinstance(subject, str) or not subject or len(subject) > 512
                    or not isinstance(child_session, str) or not child_session
                    or len(child_session) > 512
                    or not isinstance(capabilities, list)
                    or not 1 <= len(capabilities) <= 32
                    or any(not isinstance(value, str) or not value or len(value) > 512
                           for value in capabilities)
                    or len(set(capabilities)) != len(capabilities)
                    or type(ttl) is not int or not 1 <= ttl <= 3600):
                raise ValueError
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError):
            raise HTTPException(status_code=400, detail="invalid delegation exchange request")
        try:
            parent = deps.runtime_security.delegations.verify(parent_token)
            if (parent["tenant"] != principal.tenant_id
                    or parent["sub"] != principal.agent_id
                    or parent["session_id"] != principal.session_id):
                raise ValueError
        except ValueError:
            raise HTTPException(status_code=403, detail="delegation exchange denied")
        if not set(capabilities) <= set(parent["capabilities"]):
            raise HTTPException(status_code=403, detail="delegation exchange denied")

        # Evidence is durable before issuance; neither token nor raw capability
        # names are written to audit records.
        try:
            from interceptor.approvals import argument_digest
            deps.audit.append({
                "outcome": "agent_delegation_exchange",
                "tenant": principal.tenant_id,
                "agent": principal.agent_id,
                "target": subject,
                "parent_delegation": parent["id"],
                "capability_digest": argument_digest(sorted(capabilities)),
            })
        except Exception:
            raise HTTPException(status_code=503, detail="audit unavailable; delegation not issued")
        try:
            token = deps.runtime_security.delegations.exchange_for_principal(
                parent_token,
                principal,
                subject=subject,
                session_id=child_session,
                capabilities=capabilities,
                ttl_seconds=ttl,
            )
            chain = deps.runtime_security.delegations.verify_chain(token)
        except ValueError:
            raise HTTPException(status_code=403, detail="delegation exchange denied")
        leaf = chain[-1]
        return JSONResponse({
            "token": token,
            "delegation_id": leaf["id"],
            "parent_id": leaf["parent"],
            "depth": leaf["depth"],
            "expires_at": leaf["exp"],
        }, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    # ---- admin control plane, gated by the admin SCOPE (not a username) ----
    async def admin_guard(request: Request, principal: Principal = Depends(current_principal)):
        if deps.workloads is not None:
            try:
                is_machine = bool(principal.workload_id or principal.workload_epoch) or deps.workloads.registered(principal)
            except Exception:
                raise HTTPException(503, 'Workload enforcement unavailable')
            if is_machine:
                raise HTTPException(403, 'Workload identities cannot administer the gateway')
        try:
            require_admin(principal, cfg)
        except AuthError as e:
            raise HTTPException(status_code=403, detail=str(e))
        request.state.principal = principal
        return principal
    if deps.admin_router is not None:
        app.include_router(deps.admin_router, dependencies=[Depends(admin_guard)])
    from interceptor.runtime_admin import create_runtime_admin, operator_page
    app.include_router(create_runtime_admin(deps), dependencies=[Depends(admin_guard)])
    app.add_api_route("/operator", operator_page, methods=["GET"], include_in_schema=False)

    async def _authorize_source_read(principal: Principal, el: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """resources/read and prompts/get: approval pin, identity role, bounded
        arguments. Every decision is audited without content (EG-05): an approved
        exact URI or prompt name (operator configuration) by name, anything the
        caller chose (unapproved names, template-expanded URIs) as an opaque
        tenant-scoped reference. Prompt arguments are never recorded."""
        req_id = el.get("id")
        method = el["method"]
        params = _params(el)
        reading = method == "resources/read"
        target = _read_target(el)
        kind = "resource" if reading else "prompt"
        pinned = getattr(deps.schema_lock, "resource_locks" if reading else "prompt_locks", None) or {}

        def target_detail() -> str:
            if not isinstance(target, str):
                return "invalid"
            if target in pinned:
                return target[:512]
            return audit_schema.reference_text(deps.audit, principal.tenant_id, target)

        def deny(code: int, reason: str, *, enforce_always: bool = False):
            record("deny_" + kind, principal, method, code, f"{target_detail()} ({reason})")
            denial = fault(req_id, code, f"ANTI_GRAVITY_INTERCEPT: {reason}")
            return denial if enforce_always else blocks(denial)

        if deps.workloads is not None or deps.output_provenance is not None:
            # Those controls bind every data-bearing call to a tool action.
            return deny(E_ACTION, f"{kind} access is unavailable with workload or output provenance policy",
                        enforce_always=True)
        allowed_keys = {"uri", "_meta"} if reading else {"name", "arguments", "_meta"}
        if not isinstance(target, str) or not target or set(params) - allowed_keys:
            return deny(E_INVALID, f"invalid {method} parameters")
        try:
            allowed = await deps.rbac.allowed_tools(principal.agent_id, tenant_id=principal.tenant_id)
        except Exception as exc:
            logger.error("RBAC store down, failing closed: %s", exc)
            d = deny(E_RBAC, "Authorization unavailable — denied (fail-closed).")
            if d is not None:
                return d
            allowed = {"*"}
        waf_err = await _waf_ingress(deps.waf, {"uri": target} if reading else (params.get("arguments") or {}))
        if waf_err:
            d = deny(E_WAF, waf_err)
            if d is not None:
                return d
        verdict = (deps.schema_lock.readable(target) if reading
                   else deps.schema_lock.check_prompt_get(target, params.get("arguments")))
        if not verdict.ok:
            return deny(E_SCHEMA, verdict.reason)
        # EG-10: an approved resource, template or prompt still needs its own grant;
        # the listings use the same decision (grants.listing_allowed), so discovery
        # matches use. Unapproved targets were refused just above.
        via = "template" if reading and verdict.reason == "template" else "exact"
        if not grants.read_allowed(allowed, deps.schema_lock, method, target, via):
            d = deny(E_RBAC, "Unauthorized resource or prompt access.")
            if d is not None:
                return d
        detail = target_detail()
        if reading and verdict.reason == "template":
            detail += " (template)"
        await arecord("allow_" + kind, principal, method, 0, detail)
        return None

    # Pin observations live in memory. After a restart a pinned tool is not
    # callable until its live upstream definition is matched again; rather than
    # trusting a persisted "verified" flag (the upstream may have changed while
    # the gateway was down), the first call re-observes the upstream listing.
    # Single-flight with a cooldown, so callers cannot drive upstream load.
    # EG-24: a high-impact tool whose observation is older than PIN_MAX_AGE is
    # re-observed the same way before the call; the caller fails closed when
    # this returns anything but "observed" and the pin is still stale.
    reverify_state = {"lock": None, "last": float("-inf")}
    REVERIFY_COOLDOWN_SECONDS = 5.0

    def pin_stale(tool_name: str) -> bool:
        stale = getattr(deps.schema_lock, "observation_stale", None)
        return bool(getattr(deps.schema_lock, "enforce", True) and callable(stale) and stale(tool_name, PIN_MAX_AGE))

    async def reverify_pins(principal: Principal, tool_name: str, transport: tuple,
                            high_impact: bool = False) -> str:
        standard_mcp = transport[0]
        if deps.upstream_sessions is not None or deps.http_client is None:
            return "unavailable"  # session-bound upstreams are observed only through tools/list
        if reverify_state["lock"] is None:
            reverify_state["lock"] = asyncio.Lock()
        async with reverify_state["lock"]:
            if not deps.schema_lock.needs_observation(tool_name) and not (high_impact and pin_stale(tool_name)):
                return "observed"  # a concurrent request already re-observed it
            now = time.monotonic()
            if now - reverify_state["last"] < REVERIFY_COOLDOWN_SECONDS:
                return "unavailable"
            reverify_state["last"] = now
            message = {"jsonrpc": "2.0", "id": "evilgum-pin-reverify", "method": "tools/list", "params": {}}
            try:
                if standard_mcp:
                    from interceptor.mcp_transport import LEGACY_VERSION
                    response = await forward_json(deps.http_client, cfg, message,
                                                  protocol_version=LEGACY_VERSION,
                                                  approved=_approved_features(deps))
                else:
                    upstream = await deps.http_client.post(cfg.upstream_url, json=message)
                    upstream.raise_for_status()
                    response = upstream.json()
                tools = response["result"]["tools"]
                if not isinstance(tools, list):
                    raise ValueError("invalid tool listing")
            except Exception as exc:
                logger.warning("schema pin re-observation failed: %s", exc.__class__.__name__)
                await arecord("schema_reverify_failed", principal, tool_name, E_SCHEMA, exc.__class__.__name__)
                return "unavailable"
            for tool in tools:
                if isinstance(tool, dict) and tool.get("name") in deps.schema_lock.locks:
                    verdict = deps.schema_lock.check(tool)
                    if not verdict.ok and not getattr(verdict, "hidden", False):
                        dispatch_alert("SchemaDriftRugPull", verdict.reason)
            await arecord("schema_reverify", principal, tool_name, 0, "approved pins re-observed upstream")
            return "observed"

    def macaroon_denial(principal: Principal, el: Dict[str, Any], macaroon_token: Optional[str],
                        tool_name: Optional[str], arguments: Any) -> Optional[Dict[str, Any]]:
        """A capability token is a restriction: once presented, every caveat it
        carries (tool, tenant, agent, session, method, expiry, privilege,
        resource) must hold for this element, and unknown caveats deny."""
        method = el.get("method")
        subject = tool_name or method
        if macaroon_token:
            if deps.macaroon is None:
                reason = "macaroon evaluation unavailable"
            else:
                try:
                    deps.macaroon.authorize(
                        macaroon_token, tool=tool_name, tenant=principal.tenant_id,
                        agent=principal.agent_id, session=principal.session_id, method=method,
                        arguments=arguments,
                        privilege=("write" if tool_name and cfg.is_sink(tool_name) else "read"))
                    return None
                except SecurityError as exc:
                    reason = str(exc)
            record("deny_macaroon", principal, subject, E_MACAROON, reason)
            return blocks(fault(el.get("id"), E_MACAROON,
                                f"ANTI_GRAVITY_INTERCEPT: Macaroon verification failed: {reason}."))
        if cfg.macaroon_required and deps.macaroon is not None:
            record("deny_macaroon", principal, subject, E_MACAROON, "required")
            return blocks(fault(el.get("id"), E_MACAROON, "ANTI_GRAVITY_INTERCEPT: Macaroon required."))
        return None

    async def _authorize_element(principal: Principal, el: Dict[str, Any], macaroon_token: Optional[str],
                                 transport: Optional[tuple] = None) -> Optional[Dict[str, Any]]:
        """Run non-stateful checks for one element. Returns a fault dict if denied, else None."""
        req_id = el.get("id")
        method = el.get("method")
        if method in SOURCE_READ_METHODS:
            params = _params(el)
            d = macaroon_denial(principal, el, macaroon_token, None,
                                {"uri": params.get("uri")} if method == "resources/read"
                                else params.get("arguments"))
            if d is not None:
                return d
            return await _authorize_source_read(principal, el)
        if method != "tools/call":
            return None
        params = _params(el)
        tool_name = params.get("name", "")
        arguments = _args(params)
        if not isinstance(arguments, dict):
            await arecord("deny_arguments", principal, tool_name, E_INVALID, "Arguments must be an object")
            return blocks(fault(req_id, E_INVALID, "Tool arguments must be an object"))

        # WAF ingress (detection only, never mutates what we forward)
        waf_skip = deps.action_policy.waf_skip(tool_name) if hasattr(deps.action_policy, "waf_skip") else frozenset()
        waf_err = await _waf_ingress(deps.waf, arguments, waf_skip)
        if waf_err:
            await arecord("deny_waf", principal, tool_name, E_WAF, waf_err)
            d = blocks(fault(req_id, E_WAF, f"ANTI_GRAVITY_INTERCEPT: {waf_err}"))
            if d is not None:
                return d

        # Macaroon: verify the signature, then enforce every caveat.
        d = macaroon_denial(principal, el, macaroon_token, tool_name, arguments)
        if d is not None:
            return d

        # RBAC — fail CLOSED if the role store is unreachable (AG-CHAOS).
        try:
            authed = (not grants.reserved(tool_name)   # EG-10: a read grant never names a tool
                      and await deps.rbac.is_authorized(principal.agent_id, tool_name, tenant_id=principal.tenant_id))
        except Exception as exc:
            logger.error("RBAC store down, failing closed: %s", exc)
            await arecord("deny_rbac", principal, tool_name, E_RBAC, "store unavailable")
            d = blocks(fault(req_id, E_RBAC, "ANTI_GRAVITY_INTERCEPT: Authorization unavailable — denied (fail-closed)."))
            if d is not None:
                return d
            authed = True   # shadow/off: don't break traffic on infra error
        if not authed:
            await arecord("deny_rbac", principal, tool_name, E_RBAC)
            d = blocks(fault(req_id, E_RBAC, "ANTI_GRAVITY_INTERCEPT: Unauthorized Tool Access."))
            if d is not None:
                return d
        else:
            # Scope names are revealed only after coarse tenant/tool RBAC has
            # authorized the caller. This avoids capability enumeration.
            enforce_oauth_tool_scope(principal, tool_name)
        # Exact action/resource authorization is layered after coarse tool-name
        # RBAC. It is opt-in for migration, but fail-closed for every bound tool
        # once enabled. Arguments and bound values are never copied into audit
        # detail: field names and opaque references only (EG-05, audit_schema).
        if deps.action_policy is not None:
            binding = deps.action_policy.bindings.get(tool_name, {})
            if (binding.get("require_approval") or binding.get("require_delegation") or binding.get("require_workflow_approval") or "sensitive_data" in binding or "transaction_policy" in binding or "ci_scope" in binding or 'engagement_scope' in binding) and deps.runtime_security is None:
                return fault(req_id, E_ACTION, "Required runtime security is unavailable.")
            decision = deps.action_policy.authorize(
                principal.tenant_id, principal.agent_id, tool_name, arguments, identity=principal.identity)
            if not decision.allowed:
                await arecord("deny_action", principal, tool_name, E_ACTION, audit_schema.decision_detail(
                    deps.action_policy, tool_name, decision, principal.tenant_id, deps.audit))
                d = blocks(fault(req_id, E_ACTION,
                    "ANTI_GRAVITY_INTERCEPT: Exact action/resource authorization denied."))
                if d is not None:
                    return d
            elif deps.action_policy.enabled:
                await arecord("allow_action", principal, tool_name, 0, audit_schema.decision_detail(
                    deps.action_policy, tool_name, decision, principal.tenant_id, deps.audit))
        needs_observation = getattr(deps.schema_lock, "needs_observation", None)
        # EG-24: high impact = any sink capability, or unclassified under default deny.
        high_impact = cfg.is_sink(tool_name)
        refresh = None
        if transport is not None and ((callable(needs_observation) and needs_observation(tool_name))
                                      or (high_impact and pin_stale(tool_name))):
            refresh = await reverify_pins(principal, tool_name, transport, high_impact)
        verdict = deps.schema_lock.check_call(tool_name)
        if not verdict.ok:
            await arecord("deny_schema", principal, tool_name, E_SCHEMA, verdict.reason)
            return blocks(fault(req_id, E_SCHEMA, verdict.reason))
        if high_impact and pin_stale(tool_name):
            reason = "schema_pin_stale" if refresh == "observed" else "schema_refresh_unavailable"
            message = (f"tool '{tool_name}' requires an upstream observation newer than "
                       f"{PIN_MAX_AGE:g} seconds; refresh {'did not list it' if refresh == 'observed' else 'unavailable'}")
            await arecord("deny_schema", principal, tool_name, E_SCHEMA, reason, reason_code=reason)
            return blocks(fault(req_id, E_SCHEMA, message))
        verdict = deps.schema_lock.check_arguments(tool_name, arguments)
        if not verdict.ok:
            await arecord("deny_arguments", principal, tool_name, E_SCHEMA, verdict.reason)
            return blocks(fault(req_id, E_SCHEMA, verdict.reason))
        return None

    @app.post("/rpc")
    @app.post("/mcp")
    async def handle_rpc(request: Request, principal: Principal = Depends(current_principal)):
        if request.url.path == "/rpc" and not cfg.legacy_rpc_enabled:
            raise HTTPException(404, "Use the supported /mcp endpoint")
        # Defensive catch-all: no malformed input may produce an unhandled 500 or leak a
        # stack trace. HTTPException (413/401) passes through; anything else fails closed.
        state = _RequestAudit()
        token = _REQUEST_AUDIT.set(state)
        try:
            response = await _handle_rpc(request, principal)
        finally:
            _REQUEST_AUDIT.reset(token)
            # EG-07: a dispatched covered call is no longer in flight.
            emergency_stop.in_flight(deps).end(getattr(request.state, "stop_in_flight", None))
        return await _settle_request(state, response, principal)

    def stop_decision(principal: Principal, elements) -> Optional[tuple]:
        """EG-07: the one emergency-stop decision, synchronous (no await) so it can sit
        immediately before dispatch. None: not stopped. Else (kind, tool) where kind
        is the stop's kind or "unavailable" (the stop store could not be read)."""
        if not emergency_stop.configured(deps):
            return None
        tools = [_params(el).get("name") for el in elements
                 if isinstance(el, dict) and el.get("method") == "tools/call"]
        try:
            kind = emergency_stop.active_stop(deps, principal, tools)
            if kind is None:
                return None
            tool = None
            if kind == "tool":
                stopped = emergency_stop.stopped_tools(deps, principal, tools)
                tool = next((t for t in tools if t in stopped), None)
            return kind, tool
        except emergency_stop.StopUnavailable:
            logger.error("emergency stop store unavailable, failing closed")
            return "unavailable", None

    async def refuse_for_stop(principal: Principal, elements, decision) -> Response:
        """The refusal of a stopped request, with its one terminal audit record (EG-16).
        A stop is containment, not policy: it refuses in enforce, shadow and off alike."""
        kind, tool = decision
        single = elements[0] if len(elements) == 1 and isinstance(elements[0], dict) else {}
        if kind == "unavailable":
            return _refused("refused", emergency_stop.UNAVAILABLE, JSONResponse(fault(single.get("id"), E_UPSTREAM,
                "Emergency stop status unavailable; request not forwarded."), status_code=503))
        if deps.audit is not None:
            try:
                await _audit_durable(deps.audit, {"outcome": "deny_emergency_stop", "tenant": principal.tenant_id,
                    "agent": principal.agent_id, "session": principal.session_id, "tool": tool, "code": E_ACTION,
                    "stop": kind, "reason_code": emergency_stop.REASON,
                    "methods": [el.get("method") for el in elements if isinstance(el, dict)][:100]})
            except Exception:
                logger.error("emergency stop audit record failed")   # settle records the refusal instead
                _refused("deny", emergency_stop.REASON, None)
        if deps.metrics is not None:
            try:
                deps.metrics.decision("deny_emergency_stop")
            except Exception:
                pass
        return JSONResponse(fault(single.get("id"), E_ACTION,
            "ANTI_GRAVITY_INTERCEPT: Emergency stop active for this workspace, agent or tool; request not forwarded."))

    async def _settle_request(state, response, principal):
        """Exactly one terminal record per audited request (EG-16). A request
        settled by a decision record (allow, deny_*, response_error, ...) is
        done; otherwise the gateway records the typed outcome of its response.
        If that record cannot be made durable after the intent was recorded,
        the response is withheld: an unrecorded outcome is never reported as done."""
        if deps.audit is None or state.final is not None:
            return response
        final, reason = _response_outcome(response, state)
        token = _REQUEST_AUDIT.set(state)
        try:
            await _audit_durable(deps.audit, {"outcome": audit_schema.TERMINAL_RECORD,
                "tenant": getattr(principal, "tenant_id", None), "agent": getattr(principal, "agent_id", None),
                "session": getattr(principal, "session_id", None), "final": final, "reason_code": reason,
                "status": getattr(response, "status_code", None)})
        except Exception:
            logger.error("terminal audit record failed (%s/%s)", final, reason)
            if state.intent or state.dispatched:
                return JSONResponse(fault(None, E_UPSTREAM, "Audit storage unavailable; outcome not recorded. "
                    "Execution may have occurred; do not automatically retry."), status_code=503)
        finally:
            _REQUEST_AUDIT.reset(token)
        return response

    async def _handle_rpc(request: Request, principal: Principal):
        t0 = time.perf_counter()
        request.state.inventory_event = None
        request.state.inventory_dispatched = False
        try:
            response = await _rpc_impl(request, principal)
        except HTTPException as exc:
            response = JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        except Exception as exc:
            logger.exception("unhandled error in /rpc, failing closed: %s", exc)
            response = JSONResponse(fault(None, E_INVALID, "ANTI_GRAVITY_INTERCEPT: malformed request rejected."), status_code=400)
        finally:
            if deps.metrics is not None:
                try:
                    deps.metrics.observe_latency(time.perf_counter() - t0)
                except Exception:
                    pass
        if request.state.inventory_event is not None:
            try:
                import json
                body = json.loads(response.body) if response.body else {}
                failed = response.status_code >= 400 or (isinstance(body, dict) and (
                    'error' in body or isinstance(body.get('result'), dict) and body['result'].get('isError') is True))
                await _audit_durable(deps.audit, {'outcome': 'inventory_response', 'tenant': principal.tenant_id,
                    'inventory_seq': request.state.inventory_event[1], 'failed': bool(failed),
                    'dispatched': request.state.inventory_dispatched})
                # Synced SQLite writes run off the event loop (other requests keep flowing).
                await asyncio.to_thread(deps.inventory.complete, request.state.inventory_event,
                    dispatched=request.state.inventory_dispatched, failed=bool(failed))
            except Exception:
                return JSONResponse(fault(None, E_UPSTREAM,
                    'Inventory recording failed. Execution may have occurred; do not automatically retry.'), status_code=503)
        return response

    async def _rpc_impl(request: Request, principal: Principal):
        if deps.project_trust is not None:
            try: deps.project_trust.check(cfg.upstream_url)
            except Exception:
                return JSONResponse(fault(None,E_UPSTREAM,'Project trust unavailable or changed; request not forwarded.'),status_code=503)
        if deps.mode_policy is not None:
            try:
                deps.mode_policy.check(cfg, deps)
            except Exception:
                return JSONResponse(fault(None, E_UPSTREAM, "Signed mode policy unavailable or changed; request not forwarded."), status_code=503)
        standard_mcp = request.url.path == "/mcp"
        if standard_mcp:
            validate_headers(request, cfg)
        # Tenant-scoped, so taint and rate limits never collide across tenants. EG-13:
        # rate limits use the principal scope; taint uses the principal scope or, for a
        # verified task claim with task isolation on, the task scope (taint.task_scoped).
        from interceptor.taint import task_scoped, taint_scope_of
        session_id = taint_scope_of(principal, cfg)
        taint = task_scoped(deps.taint, cfg)
        if deps.metrics is not None:
            deps.metrics.request()

        body = await _read_capped_body(request, cfg.max_body_bytes)

        # AG-CHAOS: fail CLOSED if the rate-limit backend (Redis) is unreachable.
        # In OFF (incident passthrough) the limiter is skipped entirely.
        if not OFF:
            try:
                rl_ok = await deps.rate_limiter.consume(principal.scope_id, agent=principal.agent_id)
            except Exception as exc:
                logger.error("rate-limit backend down, failing closed: %s", exc)
                d = blocks(fault(None, E_RATE, "ANTI_GRAVITY_INTERCEPT: Limiter unavailable — denied (fail-closed)."))
                if d is not None:
                    return JSONResponse(d, status_code=503)
                rl_ok = True
            if not rl_ok:
                await arecord("deny_rate", principal, None, E_RATE)
                d = blocks(fault(None, E_RATE, "ANTI_GRAVITY_INTERCEPT: Rate Limit Exceeded."))
                if d is not None:
                    return JSONResponse(d)

        import json
        try:
            parsed = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return JSONResponse(fault(None, E_PARSE, "Parse error"), status_code=400)

        protocol_version = None
        if standard_mcp:
            from interceptor.mcp_transport import (UnsupportedProtocolVersion, unsupported_version_error,
                                                   HeaderMismatch, header_mismatch_error)
            try:
                protocol_version = validate_message(request, parsed)
            except UnsupportedProtocolVersion as exc:
                return JSONResponse(unsupported_version_error(parsed, exc), status_code=400)
            except HeaderMismatch as exc:
                # EG-11: MCP HeaderMismatch; nothing is forwarded.
                return JSONResponse(header_mismatch_error(parsed, exc), status_code=400)
            if deps.upstream_sessions is not None and protocol_version != '2025-11-25':
                return JSONResponse(fault(parsed.get('id'), E_INVALID,
                    'Experimental upstream sessions require MCP 2025-11-25.'), status_code=400)

        # EG-07: the emergency stop is decided before any other work, so a stopped
        # caller causes no inspection, pin re-observation or upstream traffic.
        stop = stop_decision(principal, parsed if isinstance(parsed, list) else [parsed])
        if stop is not None:
            return await refuse_for_stop(principal, parsed if isinstance(parsed, list) else [parsed], stop)

        if standard_mcp and parsed.get("method") == "server/discover":
            from interceptor.mcp_transport import discovery_response
            await arecord("protocol_discovery", principal, None, 0, protocol_version)
            return JSONResponse(discovery_response(parsed, _approved_features(deps)))

        # 2026-07-28 is stateless and has no initialize exchange. When a
        # legacy client uses a modern upstream, EvilGum terminates the legacy
        # handshake itself and bridges subsequent tools requests explicitly.
        if (standard_mcp and protocol_version == "2025-11-25"
                and cfg.mcp_upstream_protocol_version == "2026-07-28"):
            if parsed.get("method") == "initialize":
                from interceptor.mcp_transport import legacy_initialize_response
                await arecord("protocol_initialize_bridge", principal, None, 0, protocol_version)
                return JSONResponse(legacy_initialize_response(parsed, _approved_features(deps)))
            if parsed.get("method") == "notifications/initialized":
                await arecord("protocol_initialized_bridge", principal, None, 0, protocol_version)
                return Response(status_code=202)

        # AG-02: normalize single object AND batch array; validate every envelope.
        is_batch = isinstance(parsed, list)
        elements: List[Any] = parsed if is_batch else [parsed]
        if not elements or not all(_is_valid_envelope(e) for e in elements):
            return JSONResponse(fault(None, E_INVALID, "Invalid JSON-RPC envelope"), status_code=400)

        # AG-19: reject unknown methods (fail closed) so nothing unmediated is forwarded.
        # A protocol scope boundary, including in shadow/off mode. Resources and
        # prompts are limited to the read-only, approval-pinned methods.
        for el in elements:
            if el.get("method") not in KNOWN_METHODS:
                return JSONResponse(fault(el.get("id"), E_INVALID,
                    f"ANTI_GRAVITY_INTERCEPT: method '{el.get('method')}' not permitted."), status_code=400)
            # The gateway always returns the complete approved tool list and
            # never issues a cursor, so any client cursor is invalid (MCP:
            # -32602). It is refused, never forwarded to steer upstream paging.
            if el.get("method") in LIST_METHODS and _params(el).get("cursor") is not None:
                return JSONResponse(fault(el.get("id"), -32602,
                    f"Invalid params: {el.get('method')} pagination cursors are not accepted; "
                    "the complete approved list is returned without a cursor."), status_code=400)

        if deps.workloads is not None:
            if is_batch:
                return JSONResponse(fault(None, E_INVALID, 'Workload policy requires a single request.'), status_code=400)

        if deps.inventory is not None:
            if is_batch:
                return JSONResponse(fault(None, E_INVALID, 'Inventory requires a single request.'), status_code=400)
            try:
                element = elements[0]
                tool = _params(element).get('name') if element['method'] == 'tools/call' else None
                action = version = None
                if tool and deps.action_policy is not None and deps.action_policy.enabled:
                    decision = deps.action_policy.authorize(principal.tenant_id, principal.agent_id,
                        tool, _params(element).get('arguments', {}), identity=principal.identity)
                    if decision.allowed:
                        # The inventory feeds the portal activity view: policy-named
                        # actions by name, an action taken from arguments by reference.
                        action = audit_schema.report_action(deps.action_policy, tool, decision.action,
                                                            principal.tenant_id, deps.audit)
                        version = deps.action_policy.version
                event = await asyncio.to_thread(deps.inventory.begin, principal, method=element['method'], tool=tool,
                    action=action, policy_version=version, provider='gateway-safe-fetch'
                    if deps.safe_fetch is not None and deps.safe_fetch.handles(tool or '') else cfg.upstream_url,
                    mode=cfg.enforcement_mode)
                request.state.inventory_event = event
                await _audit_durable(deps.audit, {'outcome': 'inventory_observed', 'tenant': principal.tenant_id,
                    'inventory_seq': event[1]})
            except Exception:
                return JSONResponse(fault(None, E_UPSTREAM, 'Inventory unavailable; request not forwarded.'), status_code=503)

        if deps.workloads is not None:
            for el in elements:
                if el['method'] == 'tools/call':
                    denied = workload_tool_denial(principal, el)
                    if denied is not None: return denied
        macaroon_token = request.headers.get("x-mcp-macaroon")

        # Pass 1: stateless checks (WAF, macaroon, RBAC) for every element.
        # Skipped wholesale only in OFF (incident passthrough); in shadow the
        # checks run and record would-blocks but never return a denial.
        if not OFF:
            for el in elements:
                denial = await _authorize_element(principal, el, macaroon_token,
                                                  transport=(standard_mcp, protocol_version))
                if denial is not None:
                    return JSONResponse(denial)   # fail closed; nothing forwarded

        # EG-11: schema-defined (x-mcp-header) parameter headers. Checked after
        # pass 1, when the reviewed tool definition has been observed, and in
        # every mode: a protocol inconsistency is never forwarded.
        if standard_mcp and _MODERN_MCP in (protocol_version, cfg.mcp_upstream_protocol_version):
            from interceptor.mcp_transport import HeaderMismatch, check_parameter_headers, header_mismatch_error
            for el in elements:
                if el.get("method") != "tools/call":
                    continue
                mappings = _parameter_headers(deps, _params(el).get("name"))
                if mappings is None:
                    return JSONResponse(fault(el.get("id"), E_SCHEMA,
                        "Tool unavailable: its x-mcp-header mapping is invalid."))
                if protocol_version == _MODERN_MCP:
                    try:
                        check_parameter_headers(request, el, mappings)
                    except HeaderMismatch as exc:
                        return JSONResponse(header_mismatch_error(el, exc), status_code=400)

        # Pass 2: taint gate for tool_call elements, in order, under one session lock.
        tool_calls = [e for e in elements if e.get("method") == "tools/call"]
        source_reads = [e for e in elements if e.get("method") in SOURCE_READ_METHODS]
        if deps.output_provenance is not None and tool_calls and (is_batch or len(elements) != 1):
            return JSONResponse(fault(None, E_ACTION, "Output provenance requires single-call dispatch."), status_code=400)
        safe_fetch_plan = None
        safe_fetch_element = next((el for el in tool_calls
            if deps.safe_fetch is not None
            and deps.safe_fetch.handles(_params(el).get("name", ""))), None)
        if safe_fetch_element is not None:
            # A gateway-owned fetch is never mixed with upstream work. Its
            # network policy remains fail-closed even in shadow/off mode.
            if not standard_mcp or is_batch or len(tool_calls) != 1 or len(elements) != 1:
                await arecord("deny_safe_fetch", principal,
                       _params(safe_fetch_element).get("name", ""), E_ACTION,
                       "safe_fetch_requires_single_mcp_call")
                return JSONResponse(fault(safe_fetch_element.get("id"), E_ACTION,
                    "Gateway safe fetch requires one MCP tool call."), status_code=400)
            try:
                safe_fetch_plan = await asyncio.to_thread(
                    deps.safe_fetch.prepare,
                    _params(safe_fetch_element).get("name", ""),
                    _params(safe_fetch_element).get("arguments", {}),
                )
            except Exception as exc:
                from interceptor.safe_fetch import SafeFetchError
                reason = exc.code if isinstance(exc, SafeFetchError) else "safe_fetch_unavailable"
                await arecord("deny_safe_fetch", principal,
                       _params(safe_fetch_element).get("name", ""), E_ACTION, reason)
                return JSONResponse(fault(safe_fetch_element.get("id"), E_ACTION,
                    "Gateway safe fetch denied the request."))
        if standard_mcp and OFF:
            for el in tool_calls:
                enforce_oauth_tool_scope(principal, _params(el).get("name", ""))
        containment = getattr(deps.action_policy, "containment", None)
        if containment is not None and not containment.active:
            containment = None
        contained = None
        if (tool_calls or source_reads) and not OFF:
            try:
                lock_cm = taint.get_lock(session_id)
                exception_uses = []
                async with lock_cm:
                    denied_el = None
                    for el in elements:
                        if el.get("method") in SOURCE_READ_METHODS:
                            # Resource contents and prompt messages are upstream
                            # data: the session is tainted before dispatch.
                            await taint.mark_tainted(session_id)
                            continue
                        if el.get("method") != "tools/call":
                            continue
                        params = _params(el)
                        name = params.get("name", "")
                        lock = getattr(deps, "schema_lock", None)
                        declared = lock.declared_parameters(name) if lock is not None else frozenset()
                        extra = {}
                        if lock is not None and any(rule.sink_tool == name for rule in getattr(cfg, "flow_exceptions", ())):
                            # Exceptions are judged against the pinned, observed schema only.
                            uses = []
                            extra = {"parameter_schemas": lock.parameter_schemas(name), "exception_uses": uses}
                            exception_uses.append((name, uses))
                        permitted = await taint.evaluate_tool_call(session_id, name, params.get("arguments"), declared, **extra)
                        if not permitted:
                            denied_el = el
                            break
                        if containment is not None:
                            # Model-free containment: destinations, canaries, private-data flow.
                            scope = private_scope(session_id)
                            private = bool(containment.private_sources) and \
                                await taint.get_level(scope) == TaintLevel.TAINTED
                            verdict = containment.check_call(name, params.get("arguments"), private_read=private)
                            if verdict is not None:
                                contained = (el, verdict)
                                break
                            if containment.is_private_source(name):
                                await taint.mark_tainted(scope)
            except Exception as exc:
                logger.error("taint backend down, failing closed: %s", exc)
                return JSONResponse(fault(None, E_TAINT, "ANTI_GRAVITY_INTERCEPT: IFC engine unavailable — denied (fail-closed)."), status_code=503)
            if denied_el is not None:
                denied_name = _params(denied_el).get("name", "")
                msg = f"Tainted session '{session_id}' attempted sink '{denied_name}'."
                dispatch_alert("DataExfiltrationAttempt", msg)
                await arecord("deny_taint", principal, denied_name, E_TAINT, msg)
                d = blocks(fault(denied_el.get("id"), E_TAINT,
                    "ANTI_GRAVITY_INTERCEPT: Cross-boundary exfiltration attempt blocked."))
                if d is not None:
                    return JSONResponse(d)
            if contained is not None:
                el, verdict = contained
                dispatch_alert(verdict.alert, f"{verdict.code} on '{verdict.tool}' in session '{session_id}'")
                await arecord("deny_containment", principal, verdict.tool, E_ACTION, verdict.code)
                d = blocks(fault(el.get("id"), E_ACTION, "Evilgum containment: " + verdict.message))
                if d is not None:
                    return JSONResponse(d)
            # A flow exception permitted a call the value check would otherwise
            # have blocked: record the rule, tools and argument, never values.
            # Without a durable record the call is not forwarded.
            for sink_name, uses in exception_uses:
                if not uses:
                    continue
                entry = {"outcome": "allow_flow_exception", "tenant": principal.tenant_id,
                         "agent": principal.agent_id, "session": principal.session_id, "tool": sink_name,
                         "rules": [rule.as_dict() for rule in uses]}
                logger.info("IFC(value) flow exception applied: sink '%s' argument(s) %s", sink_name,
                            ",".join(sorted({rule.sink_argument for rule in uses})))
                if deps.audit is None:
                    if cfg.audit_required:
                        return JSONResponse(fault(None, E_UPSTREAM, "Audit storage unavailable; request not forwarded."), status_code=503)
                    continue
                try:
                    await _audit_durable(deps.audit, entry)
                except Exception:
                    logger.error("audit append failed")
                    return JSONResponse(fault(None, E_UPSTREAM, "Audit storage unavailable; request not forwarded."), status_code=503)

        # Forward upstream over verified mTLS (AG-03). Payload is unchanged (AG-08).
        if cfg.audit_required:
            try:
                if deps.audit is None:
                    raise RuntimeError("Audit store missing")
                await _audit_durable(deps.audit, {"outcome": "forward_intent", "tenant": principal.tenant_id,
                    "agent": principal.agent_id, "session": principal.session_id,
                    "methods": [el["method"] for el in elements]})
            except Exception:
                return _refused("refused", "audit_unavailable", JSONResponse(fault(None, E_UPSTREAM, "Audit storage unavailable; request not forwarded."), status_code=503))
        # --- protection packs: pre-dispatch (workflow approval, raw-secret requests) ---
        if deps.protections is not None and tool_calls:
            from interceptor.protection_packs import ProtectionDenied
            try:
                deps.protections.before_dispatch(principal, tool_calls, request.headers,
                    single=standard_mcp and not is_batch and len(elements) == 1,
                    runtime_security=deps.runtime_security, audit_sink=deps.audit.append if deps.audit is not None else None)
            except ProtectionDenied as exc:
                await arecord("deny_protection", principal, ",".join(_params(e).get("name", "") for e in tool_calls), E_ACTION, exc.reason)
                return JSONResponse(fault(tool_calls[0].get("id"), E_ACTION, "Protection pack denied the call: " + exc.reason))
            except Exception:
                return _refused("refused", "protection_storage_unavailable", JSONResponse(fault(None, E_UPSTREAM, "Protection pack storage unavailable; request not forwarded."), status_code=503))
        # --- end protection packs: pre-dispatch ---
        runtime_intent = None
        gateway_attestation = None
        provider_receipts = []
        if deps.runtime_security is not None and tool_calls:
            if not standard_mcp or is_batch or OFF or SHADOW or deps.audit is None:
                return _refused("refused", "runtime_security_unavailable", JSONResponse(fault(None, E_ACTION, "Runtime security requires enforced single-call dispatch and audit."), status_code=400))
            try:
                # Durable intent, ledger and lineage writes run off the event loop so
                # concurrent requests share commits instead of waiting in line.
                runtime_intent, gateway_attestation = await asyncio.to_thread(
                    deps.runtime_security.before_dispatch, principal, tool_calls[0], request.headers, deps.audit)
            except ValueError:
                return _refused("deny", "runtime_authorization_denied", JSONResponse(fault(tool_calls[0].get("id"), E_ACTION, "Runtime authorization denied.")))
            except Exception:
                return _refused("refused", "runtime_storage_unavailable", JSONResponse(fault(None, E_UPSTREAM, "Runtime security storage unavailable; request not forwarded."), status_code=503))
        output_observation = None
        if deps.project_trust is not None:
            try: deps.project_trust.check(cfg.upstream_url)
            except Exception:
                return _refused('refused', 'project_trust_changed', JSONResponse(fault(None,E_UPSTREAM,'Project trust changed before dispatch; request not forwarded.'),status_code=503))
        if deps.mode_policy is not None:
            try:
                deps.mode_policy.check(cfg, deps)
            except Exception:
                return _refused("refused", "mode_policy_changed", JSONResponse(fault(None, E_UPSTREAM, "Signed mode policy changed before dispatch; request not forwarded."), status_code=503))
        if deps.output_provenance is not None and tool_calls:
            from interceptor.output_provenance import OutputSinkDenied
            try:
                output_observation = deps.output_provenance.reserve(principal, tool_calls[0],
                    "gateway-safe-fetch" if safe_fetch_plan is not None else cfg.upstream_url,
                    is_sink=cfg.is_sink(_params(tool_calls[0])["name"]))
                await _audit_durable(deps.audit, {"outcome": "output_observation_reserved", "tenant": principal.tenant_id,
                    "agent": principal.agent_id, "observation_id": output_observation})
            except OutputSinkDenied:
                await arecord("deny_output_sink", principal, _params(tool_calls[0])["name"], E_TAINT)
                return JSONResponse(fault(tool_calls[0].get("id"), E_TAINT, "Untrusted tool output prevents this sink action."))
            except Exception:
                return _refused("refused", "output_provenance_unavailable", JSONResponse(fault(None, E_UPSTREAM, "Output provenance unavailable; request not forwarded."), status_code=503))
        if deps.workloads is not None:
            # Recheck after asynchronous authorization/taint work and immediately
            # before dispatch; stale workers and offboarded identities fail closed.
            if deps.identity_registry is not None:
                try:
                    await _identity_authorize(deps.identity_registry, principal)
                except Exception:
                    _refused('deny', 'workload_revoked', None)
                    raise HTTPException(403, 'Workload identity no longer authorized')
            enforce_workload(principal)
            for el in tool_calls:
                denied = workload_tool_denial(principal, el)
                if denied is not None: return denied
        if deps.inventory is not None:
            try:
                await _audit_durable(deps.audit, {'outcome': 'inventory_dispatch', 'tenant': principal.tenant_id,
                    'inventory_seq': request.state.inventory_event[1]})
                await asyncio.to_thread(deps.inventory.dispatch, request.state.inventory_event)
                request.state.inventory_dispatched = True
            except Exception:
                return _refused('refused', 'inventory_unavailable', JSONResponse(fault(None, E_UPSTREAM, 'Inventory unavailable; request not forwarded.'), status_code=503))
        # EG-07: decided again with no await before the upstream call starts: a stop
        # recorded while this request was being checked is honoured. A call that passes
        # here is in flight; the stop acknowledgement counts it.
        stop = stop_decision(principal, elements)
        if stop is not None:
            request.state.inventory_dispatched = False
            if runtime_intent is not None:
                try:
                    import uuid
                    await asyncio.to_thread(deps.runtime_security.outcomes.apply,
                                            str(uuid.uuid4()), runtime_intent, "REJECTED")
                except Exception:
                    logger.error("Runtime outcome storage failed for an emergency stop refusal")
            return await refuse_for_stop(principal, elements, stop)
        if emergency_stop.configured(deps):
            request.state.stop_in_flight = emergency_stop.in_flight(deps).begin(principal.tenant_id)
        if _REQUEST_AUDIT.get() is not None:
            _REQUEST_AUDIT.get().dispatched = True   # outcome unknown from here on (EG-16)
        try:
            if safe_fetch_plan is not None:
                rpc_resp = await asyncio.to_thread(
                    deps.safe_fetch.execute, safe_fetch_plan, safe_fetch_element.get("id"))
            elif standard_mcp:
                if deps.upstream_sessions is None:
                    rpc_resp = await forward_json(deps.http_client, cfg, parsed, protocol_version=protocol_version,
                        gateway_attestation=gateway_attestation, user_assertion=principal.user_assertion or None,
                        receipt_out=provider_receipts if runtime_intent is not None else None,
                        approved=_approved_features(deps), param_headers=_call_parameter_headers(deps, parsed))
                else:
                    # Experimental (EG-25): MCP_UPSTREAM_STATEFUL_EXPERIMENTAL=true only.
                    from interceptor.upstream_sessions import (
                        SessionCleanupPending, SessionClosedAfterFailure, SessionUnavailable, close_upstream_session)
                    async def close_upstream(sid):
                        await close_upstream_session(deps.http_client, cfg, sid)
                    async def send_upstream(sid, creating):
                        observed = []
                        try:
                            response = await forward_json(deps.http_client, cfg, parsed, protocol_version=protocol_version,
                                gateway_attestation=gateway_attestation, user_assertion=principal.user_assertion or None,
                                receipt_out=provider_receipts if runtime_intent is not None else None,
                                upstream_session=sid, allow_session_creation=creating, session_out=observed,
                                approved=_approved_features(deps), param_headers=_call_parameter_headers(deps, parsed))
                            if creating and (not isinstance(response, dict) or 'result' not in response):
                                raise ValueError('Upstream initialization failed')
                            return response, observed[0] if observed else None
                        except BaseException as failure:
                            if creating and observed:
                                try:
                                    await asyncio.shield(close_upstream(observed[0]))
                                except BaseException:
                                    raise SessionCleanupPending(observed[0]) from None
                                if isinstance(failure, Exception):
                                    # Created, then confirmed closed: known state, not ambiguous.
                                    raise SessionClosedAfterFailure() from None
                            raise
                    initializing = parsed.get('method') == 'initialize'
                    try:
                        rpc_resp = await deps.upstream_sessions.request(
                            (principal.tenant_id, principal.agent_id, principal.session_id),
                            initialize=initializing, send=send_upstream, close=close_upstream)
                    except SessionUnavailable as unavailable:
                        if runtime_intent is not None:
                            raise   # the generic path records the runtime outcome first
                        final, reason, text = {
                            'closed': ('error', 'upstream_session_closed',
                                       'Upstream initialization failed and its session was closed; initialize again.'),
                            'not_created': ('error', 'upstream_session_not_created', 'Upstream did not create a session.'),
                            'cleanup_pending': ('error', 'upstream_session_cleanup_pending',
                                                'Upstream initialization failed; session cleanup is pending.'),
                            'expired': ('error', 'upstream_session_expired', 'Upstream session expired; initialize again.'),
                            'ambiguous': ('refused', 'upstream_session_ambiguous',
                                          'Upstream initialization outcome is unknown; operator review required.'),
                        }.get(unavailable.outcome, ('refused', 'upstream_session_unavailable',
                                                    'Upstream session unavailable; initialize a new session.'))
                        return _refused(final, reason, JSONResponse(fault(parsed.get('id'), E_UPSTREAM, text),
                                                                    status_code=502))
                    except Exception:
                        if initializing:   # unknown creation outcome: journalled, never replayed
                            _refused('error', 'upstream_session_ambiguous', None)
                        raise
                if rpc_resp is None:
                    return Response(status_code=202)
            else:
                upstream_resp = await deps.http_client.post(cfg.upstream_url, json=parsed)
                upstream_resp.raise_for_status()
                rpc_resp = upstream_resp.json()
        except Exception as exc:
            from interceptor.safe_fetch import SafeFetchError
            if isinstance(exc, SafeFetchError):
                if runtime_intent is not None:
                    try:
                        await asyncio.to_thread(deps.runtime_security.after_dispatch, runtime_intent, failed=True)
                    except Exception:
                        logger.error("Runtime outcome storage failed after safe fetch denial")
                await arecord("deny_safe_fetch", principal,
                       _params(safe_fetch_element).get("name", "") if safe_fetch_element else None,
                       E_ACTION, exc.code)
                return JSONResponse(fault(parsed.get("id"), E_ACTION,
                    "Gateway safe fetch denied the response."))
            if runtime_intent is not None:
                try:
                    await asyncio.to_thread(deps.runtime_security.after_dispatch, runtime_intent, failed=True)
                except Exception:
                    logger.error("Runtime outcome storage failed after dispatch")
                return JSONResponse(fault(parsed.get("id"), E_UPSTREAM,
                    "Upstream outcome is unknown. Execution may have occurred; do not automatically retry."), status_code=502)
            logger.error("Upstream failed: %s", exc)
            if standard_mcp:
                message = ("Upstream response unavailable or unsupported. Tool execution may have occurred; "
                           "do not retry automatically." if tool_calls else
                           "Upstream failed or is incompatible with the supported MCP profile.")
                return JSONResponse(fault(parsed.get("id"), E_UPSTREAM,
                    message), status_code=502)
            return JSONResponse(fault(None, E_UPSTREAM, "ANTI_GRAVITY_INTERCEPT: Upstream MCP server unreachable."))

        # --- protection packs: response redaction, before provenance/taint/egress ---
        if deps.protections is not None and tool_calls:
            try:
                rpc_resp = deps.protections.after_dispatch(tool_calls, rpc_resp)
            except Exception:
                if runtime_intent is not None:
                    try:
                        await asyncio.to_thread(deps.runtime_security.after_dispatch, runtime_intent, failed=True)
                    except Exception:
                        logger.error("Runtime outcome storage failed after redaction failure")
                await arecord("deny_protection_output", principal, ",".join(_params(e).get("name", "") for e in tool_calls), E_UPSTREAM)
                return JSONResponse(fault(parsed.get("id") if isinstance(parsed, dict) else None, E_UPSTREAM,
                    "Tool output withheld: secret redaction failed. Execution may have occurred; do not retry automatically."), status_code=502)
        # --- end protection packs: response redaction ---
        if output_observation is not None:
            try:
                provenance = deps.output_provenance.finish(output_observation, tool_calls[0], rpc_resp)
                await _audit_durable(deps.audit, {"outcome": "untrusted_tool_output", "tenant": principal.tenant_id,
                    "agent": principal.agent_id, "tool": _params(tool_calls[0])["name"], **provenance})
            except Exception:
                return _refused("error", "output_provenance_failed", JSONResponse(fault(tool_calls[0].get("id"), E_UPSTREAM,
                    "Output provenance failed; response withheld. Execution may have occurred; do not retry automatically."), status_code=503))

        if runtime_intent is not None:
            try:
                outcome_verified = await asyncio.to_thread(deps.runtime_security.after_dispatch, runtime_intent,
                    receipt=provider_receipts[0] if provider_receipts else None)
            except Exception:
                return _refused("error", "outcome_storage_unavailable", JSONResponse(fault(parsed.get("id"), E_UPSTREAM,
                    "Outcome storage unavailable after dispatch. Execution may have occurred; do not automatically retry."), status_code=503))
            if not outcome_verified:
                return _refused("error", "outcome_unverified", JSONResponse(fault(parsed.get("id"), E_UPSTREAM,
                    "Provider outcome could not be verified. Execution may have occurred; do not automatically retry."), status_code=502))

        # Everything below runs after the upstream call. A failure here must
        # never look like a rejected request: the tool may already have run.
        try:
            # Post-process (handle batch or single response symmetrically).
            resp_list = rpc_resp if isinstance(rpc_resp, list) else [rpc_resp]

            # Value-level IFC (R9): fingerprint what source tools returned so a later
            # sink carrying that data can be blocked precisely.
            if cfg.taint_mode == "value":
                by_id = {r.get("id"): r for r in resp_list if isinstance(r, dict)}
                for el in tool_calls:
                    name = _params(el).get("name", "")
                    if cfg.is_source(name):
                        r = by_id.get(el.get("id"))
                        if r and isinstance(r, dict) and "result" in r:
                            await taint.capture_source_output(session_id, r["result"],
                                                                   _params(el).get("arguments"), source_tool=name)
                for el in source_reads:
                    r = by_id.get(el.get("id"))
                    if r and isinstance(r, dict) and "result" in r:
                        echoed = ({"uri": _params(el).get("uri")} if el["method"] == "resources/read"
                                  else _params(el).get("arguments"))
                        # Recorded under the method name: tool names cannot contain "/",
                        # so no tool flow exception can ever excuse resource/prompt data.
                        await taint.capture_source_output(session_id, r["result"], echoed,
                                                               source_tool=el["method"])

            out = []
            for response in resp_list:
                method = next((el["method"] for el in elements
                               if "id" in el and isinstance(response, dict)
                               and el["id"] == response.get("id")), None)
                original = next((el for el in elements if "id" in el and isinstance(response, dict)
                                 and el["id"] == response.get("id")), None)
                tool_name = (_params(original).get("name") if original and method == "tools/call" else None)
                out.append(await self_post_process(response, principal, deps, cfg, dispatch_alert, method, tool_name,
                                                   _params(original) if original else None,
                                                   protocol_version=protocol_version))
            if output_observation is not None and len(out) == 1 and isinstance(out[0].get("result"), dict):
                result = out[0]["result"]
                metadata = result.get("_meta")
                result["_meta"] = dict(metadata) if isinstance(metadata, dict) else {}
                # Reserved gateway field: never accept upstream assertions of trust.
                result["_meta"]["io.faseel.evilgum/output-provenance"] = provenance
            if standard_mcp:
                # EG-12: after every transformation, modern cacheable results
                # are private and immediately stale; legacy ones carry no
                # modern-only fields.
                from interceptor.mcp_transport import finalize_result
                for response in out:
                    method = next((el["method"] for el in elements if "id" in el and isinstance(response, dict)
                                   and el["id"] == response.get("id")), None)
                    finalize_result(response, method, protocol_version)
            response_error = next((r["error"] for r in out if isinstance(r, dict) and "error" in r), None)
            await arecord("response_error" if response_error else "allow", principal,
                   ",".join(_params(e).get("name", "") for e in tool_calls) or None,
                   response_error.get("code", E_UPSTREAM) if response_error else 0)
            return JSONResponse(out if isinstance(rpc_resp, list) else out[0])
        except AuthorizationUnavailable as exc:
            logger.error("RBAC store down after dispatch, withholding: %s", exc)
            try:
                await arecord("deny_rbac", principal, None, E_RBAC, "store unavailable after dispatch")
            except Exception:
                logger.error("audit append failed after dispatch")
            return JSONResponse(fault(parsed.get("id") if isinstance(parsed, dict) else None, E_RBAC,
                "ANTI_GRAVITY_INTERCEPT: Authorization unavailable; response withheld (fail-closed)."),
                status_code=503)
        except Exception as exc:
            logger.exception("post-dispatch processing failed: %s", exc)
            try:
                await arecord("post_dispatch_error", principal, None, E_UPSTREAM, exc.__class__.__name__)
            except Exception:
                logger.error("audit append failed after dispatch")
            return JSONResponse(fault(parsed.get("id") if isinstance(parsed, dict) else None, E_UPSTREAM,
                "Post-dispatch processing failed; response withheld. Execution may have occurred; "
                "do not automatically retry."), status_code=502)

    @app.api_route("/mcp", methods=["GET", "DELETE"])
    async def unsupported_stream(request: Request, principal: Principal = Depends(current_principal)):
        validate_headers(request, cfg)
        return Response(status_code=405, headers={"Allow": "POST"})

    # ---- operational endpoints (HA + observability), all unauthenticated ----
    @app.get("/healthz")
    async def healthz():
        """Liveness: the process is up and serving. Never touches dependencies."""
        return {"status": "ok", "mode": "off" if OFF else "shadow" if SHADOW else "enforce"}

    @app.get("/readyz")
    async def readyz():
        """Readiness: the shared state backend (Redis) is reachable, so this
        replica can safely take traffic behind a load balancer. Fail = pull it
        out of rotation, don't send it requests."""
        checks: Dict[str, str] = {}
        ok = True
        if deps.workloads is not None:
            try:
                deps.workloads.check()
                if cfg.enforcement_mode != 'enforce' or deps.action_policy is None or not deps.action_policy.enabled:
                    raise RuntimeError('Workload enforcement unavailable')
                checks['workloads'] = 'ok'
            except Exception:
                return JSONResponse({'status': 'not-ready', 'checks': {'workloads': 'unavailable'}}, status_code=503)
        if deps.project_trust is not None:
            try:
                deps.project_trust.check(cfg.upstream_url)
                checks['project_trust'] = 'ok'
            except Exception:
                return JSONResponse({'status':'not-ready','checks':{'project_trust':'unavailable'}},status_code=503)
        if deps.inventory is not None:
            try:
                deps.inventory.check()
                checks['inventory'] = 'ok'
            except Exception:
                return JSONResponse({'status': 'not-ready', 'checks': {'inventory': 'unavailable'}}, status_code=503)
        if deps.mode_policy is not None:
            try:
                deps.mode_policy.check(cfg, deps)
                checks["signed_mode_policy"] = "ok"
            except Exception:
                return JSONResponse({"status": "not-ready", "checks": {"signed_mode_policy": "unavailable"}}, status_code=503)
        try:
            rc = getattr(deps.rate_limiter, "redis", None)
            if rc is not None and hasattr(rc, "ping"):
                await rc.ping()
            checks["redis"] = "ok"
            if deps.readiness_check:
                await deps.readiness_check()
                checks["durable_state"] = "ok"
        except Exception as exc:
            ok = False
            checks["redis"] = f"unreachable: {exc.__class__.__name__}"
        status = 200 if ok else 503
        return JSONResponse({"status": "ready" if ok else "not-ready", "checks": checks}, status_code=status)

    if cfg.metrics_enabled and deps.metrics is not None:
        @app.get("/metrics")
        async def metrics_endpoint():
            return PlainTextResponse(deps.metrics.render(), media_type="text/plain; version=0.0.4")

    app.add_middleware(_NoStoreMcpResponses)
    return app


class _NoStoreMcpResponses:
    """EG-12: MCP responses are per-principal; no HTTP cache may store them."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("path") not in ("/mcp", "/rpc"):
            return await self.app(scope, receive, send)

        async def no_store(message):
            if message.get("type") == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"cache-control"]
                message = {**message, "headers": headers + [(b"cache-control", b"no-store")]}
            await send(message)
        return await self.app(scope, receive, no_store)


def _parameter_headers(deps, tool_name):
    """x-mcp-header mappings of an observed approved tool (None if invalid)."""
    lookup = getattr(deps.schema_lock, "parameter_headers", None)
    return lookup(tool_name) if callable(lookup) and isinstance(tool_name, str) else ()


def _call_parameter_headers(deps, message):
    if isinstance(message, dict) and message.get("method") == "tools/call":
        return _parameter_headers(deps, _params(message).get("name"))
    return ()


async def _filter_listing(rpc_resp, principal, deps, dispatch_alert, method):
    """resources/list, resources/templates/list, prompts/list: approved and
    pin-matching items only. An approved item whose definition drifted
    quarantines it and denies the listing, exactly like a drifted tool."""
    key, _, noun = LIST_METHODS[method]
    result = rpc_resp.get("result")
    if not isinstance(result, dict) or not isinstance(result.get(key), list):
        return fault(rpc_resp.get("id"), E_SCHEMA, f"Invalid upstream {noun} listing")
    if result.pop("nextCursor", None) is not None:
        return fault(rpc_resp.get("id"), E_UPSTREAM, f"Paginated upstream {noun} listing is unsupported here")
    try:
        allowed = await deps.rbac.allowed_tools(principal.agent_id, tenant_id=principal.tenant_id)
    except Exception:
        allowed = set()  # fail closed: list nothing
    check = {"resources/list": deps.schema_lock.check_resource,
             "resources/templates/list": deps.schema_lock.check_template,
             "prompts/list": deps.schema_lock.check_prompt}[method]
    filtered, denial = [], None
    for item in result[key]:
        verdict = check(item)
        if verdict is None:
            continue  # not approved: hidden, never readable
        if not verdict.ok:
            dispatch_alert("SchemaDriftRugPull", verdict.reason)
            denial = fault(rpc_resp.get("id"), E_SCHEMA, f"ANTI_GRAVITY_INTERCEPT: {verdict.reason}")
            continue
        filtered.append(item)
    if denial is not None:
        return denial
    # EG-10: the same per-item grant decision as the read or retrieval itself.
    result[key] = ([item for item in filtered if grants.listing_allowed(allowed, method, item)]
                   if deps.workloads is None and deps.output_provenance is None else [])
    if "cacheScope" in result:
        # The filtered listing is specific to this principal's approvals.
        result.update(cacheScope="private", ttlMs=0)
    return rpc_resp


def _check_read_result(rpc_resp, deps, method, request_params) -> Optional[Dict[str, Any]]:
    """Structural bounds on resources/read and prompts/get results. Contents
    for any URI that is not itself readable are refused, never forwarded."""
    result = rpc_resp.get("result")
    req_id = rpc_resp.get("id")
    if method == "resources/read":
        contents = result.get("contents") if isinstance(result, dict) else None
        if not isinstance(contents, list) or len(contents) > MAX_READ_CONTENTS:
            return fault(req_id, E_SCHEMA, "Invalid upstream resources/read result")
        requested = (request_params or {}).get("uri")
        for item in contents:
            if (not isinstance(item, dict) or not isinstance(item.get("uri"), str)
                    or ("text" in item) == ("blob" in item)
                    or not isinstance(item.get("text", item.get("blob")), str)):
                return fault(req_id, E_SCHEMA, "Invalid upstream resource contents")
            if item["uri"] != requested and not deps.schema_lock.readable(item["uri"]).ok:
                return fault(req_id, E_SCHEMA,
                             "ANTI_GRAVITY_INTERCEPT: Resource contents outside the approved resources withheld.")
        return None
    messages = result.get("messages") if isinstance(result, dict) else None
    if not isinstance(messages, list) or len(messages) > MAX_PROMPT_MESSAGES:
        return fault(req_id, E_SCHEMA, "Invalid upstream prompts/get result")
    for message in messages:
        if (not isinstance(message, dict) or message.get("role") not in ("user", "assistant")
                or not isinstance(message.get("content"), (dict, list))):
            return fault(req_id, E_SCHEMA, "Invalid upstream prompt message")
    return None


async def self_post_process(rpc_resp: Dict[str, Any], principal: Principal, deps: Deps,
                            cfg: PolicyConfig, dispatch_alert, method: Optional[str] = None,
                            tool_name: Optional[str] = None,
                            request_params: Optional[Dict[str, Any]] = None,
                            protocol_version: Optional[str] = None) -> Dict[str, Any]:
    if not isinstance(rpc_resp, dict):
        return rpc_resp
    if "error" in rpc_resp:
        return deps.egress.sanitize_error(rpc_resp)

    result = rpc_resp.get("result")
    if method in ("resources/list", "resources/templates/list", "prompts/list"):
        return await _filter_listing(rpc_resp, principal, deps, dispatch_alert, method)
    if method in SOURCE_READ_METHODS:
        denial = _check_read_result(rpc_resp, deps, method, request_params)
        if denial is not None:
            return denial
    # tools/list: schema-lock (AG-07) + RBAC filtering, in a single pass.
    if method == "tools/list":
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return fault(rpc_resp.get("id"), E_SCHEMA, "Invalid upstream tool listing")
        # The standard transport merges upstream pages before this point. A
        # cursor left here would expose upstream paging and an incomplete list.
        if result.pop("nextCursor", None) is not None:
            return fault(rpc_resp.get("id"), E_UPSTREAM, "Paginated upstream tool listing is unsupported here")
        try:
            allowed = await deps.rbac.allowed_tools(principal.agent_id, tenant_id=principal.tenant_id)
        except Exception as exc:
            raise AuthorizationUnavailable("RBAC store unavailable during tools/list") from exc
        workload_tools = deps.workloads.tools(principal) if deps.workloads is not None else None
        # EG-07: a tool under an emergency stop is hidden; an unreadable stop store withholds the list.
        try:
            stopped = (emergency_stop.stopped_tools(deps, principal, [t.get("name") for t in result["tools"]
                                                                     if isinstance(t, dict)])
                       if emergency_stop.configured(deps) else set())
        except emergency_stop.StopUnavailable as exc:
            raise AuthorizationUnavailable("emergency stop store unavailable during tools/list") from exc
        # EG-10: a tool no allow rule could ever grant this caller is not discoverable either.
        may_allow = getattr(deps.action_policy, "may_allow", None) if getattr(deps.action_policy, "enabled", False) else None
        filtered = []
        denial = None
        for tool in result["tools"]:
            if not isinstance(tool, dict):
                denial = fault(rpc_resp.get("id"), E_SCHEMA, "Invalid upstream tool definition")
                continue
            name = tool.get("name")
            # Tools outside this principal's approval are hidden, never pinned and
            # never callable (check_call still requires a pin), so an upstream that
            # offers more tools than were approved must not break the listing.
            if not (grants.tool_allowed(allowed, name) and (workload_tools is None or name in workload_tools)):
                continue
            if name in stopped or (may_allow is not None and not may_allow(principal.tenant_id, principal.agent_id, name)):
                continue
            verdict = deps.schema_lock.check(tool)
            if not verdict.ok and getattr(verdict, "hidden", False):
                continue  # offered upstream but never approved: hidden, not drift
            if (verdict.ok and _MODERN_MCP in (protocol_version, cfg.mcp_upstream_protocol_version)
                    and _parameter_headers(deps, name) is None):
                continue  # EG-11: invalid x-mcp-header mapping; unusable with 2026-07-28 headers
            if not verdict.ok:
                # Drift of an approved tool: it is quarantined (every call is refused
                # until an operator re-approves it) and hidden from the listing. The
                # other approved tools keep working, so one changed upstream tool
                # does not take the whole workspace down.
                dispatch_alert("SchemaDriftRugPull", verdict.reason)
                continue
            filtered.append(tool)
        if denial is not None:
            return denial
        result["tools"] = filtered
        return rpc_resp

    if method == "tools/call" and tool_name:
        verdict = deps.schema_lock.check_output(tool_name, result)
        if not verdict.ok:
            dispatch_alert("SchemaOutputViolation", verdict.reason)
            return fault(rpc_resp.get("id"), E_SCHEMA,
                f"ANTI_GRAVITY_INTERCEPT: {verdict.reason}")

    # tools/call response: egress redaction (AG-09), off the event loop.
    scan_async = getattr(deps.waf, "scan_egress_async", None)
    scanned = await scan_async(rpc_resp) if scan_async is not None else deps.waf.scan_egress(rpc_resp)
    if method not in ("tools/call", "resources/read"):
        return scanned
    return _mark_untrusted(scanned, deps, tool_name if method == "tools/call" else None)


def _mark_untrusted(rpc_resp, deps, tool_name):
    """Wrap returned text as untrusted data when the workspace's containment asks for it."""
    containment = getattr(deps.action_policy, "containment", None)
    if containment is None or not containment.mark_output or not isinstance(rpc_resp, dict) or "error" in rpc_resp:
        return rpc_resp
    return containment.wrap_output(rpc_resp, tool_name)
