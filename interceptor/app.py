"""
Production entrypoint. Builds the hardened gateway from real dependencies and
the single policy source. Run: uvicorn interceptor.app:app --host 0.0.0.0 --port 8080

Required environment (the gateway REFUSES TO START without safe values):
  GATEWAY_JWT_ALG=RS256|ES256           (HS256 allowed only when GATEWAY_ENV=dev)
  GATEWAY_JWT_PUBLIC_KEY=<PEM>          (asymmetric) or GATEWAY_JWT_SECRET (dev HS*)
  GATEWAY_JWT_AUDIENCE / GATEWAY_JWT_ISSUER
  MACAROON_ROOT_KEY=<>=32 bytes>       (no known placeholder)
  UPSTREAM_MCP_URL, MCP_UPSTREAM_PROTOCOL_VERSION=2025-11-25|2026-07-28
  UPSTREAM_CA_BUNDLE, CLIENT_CERT, CLIENT_KEY (for mTLS)
  REDIS_URL, DATABASE_URL, WEBHOOK_URL
  Optional OAuth resource mode: OAUTH_PROTECTED_RESOURCE_ENABLED=true plus
  OAUTH_RESOURCE_URI, OAUTH_AUTHORIZATION_SERVERS and reviewed scope mappings
"""
from __future__ import annotations

import os
import asyncio
import logging
import json
import http.cookiejar
import ssl
from pathlib import Path
from contextlib import asynccontextmanager

import httpx
import redis.asyncio as redis
from interceptor.metrics import MetricsCollector

from interceptor.config import load_policy
from interceptor.auth import JwtVerifier
from interceptor.taint import TaintEngine
from interceptor.durable_state import DurableState, DurableTaintEngine, SingleWorkerLock
from interceptor.rbac import RbacEngine
from interceptor.action_policy import ActionPolicyEngine
from interceptor.rate_limiter import RedisTokenBucketRateLimiter
from interceptor.schema_lock import SchemaLock
from interceptor.egress_guard import EgressGuard
from interceptor.admin import router as admin_router, init_db, sqlalchemy_role_loader
from interceptor.audit import AuditLog
from mesh.semantic_waf import SemanticWaf, PresidioAnalyzer
from mesh.sidecar import MacaroonEvaluator
from interceptor.proxy import create_app, Deps

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("gateway")

_BANNED_ROOT_KEYS = {b"anti_gravity_root_key", b"root_secret", b"", b"changeme"}


class _RejectUpstreamCookies(http.cookiejar.DefaultCookiePolicy):
    def set_ok(self, cookie, request):
        return False

    def return_ok(self, cookie, request):
        return False


def _macaroon_root() -> bytes:
    # MACAROON_ROOT_KEY_SECRET_ID reads it from AWS Secrets Manager or Vault instead.
    from interceptor.kms import secret_from_env_or_kms
    raw = secret_from_env_or_kms("MACAROON_ROOT_KEY").encode()
    if raw in _BANNED_ROOT_KEYS or len(raw) < 32:
        raise RuntimeError("Refusing to start: MACAROON_ROOT_KEY missing/placeholder/<32 bytes.")
    return raw


def build_production_app(*, verifier_factory=JwtVerifier):
    cfg = load_policy(os.environ.get("CONFIG_PATH", "config.yaml"))
    # Construct identity before opening resources; optional add-ons supply the
    # same verify(token) contract without replacing the gateway enforcement path.
    verifier = verifier_factory(cfg)
    root_key = _macaroon_root()
    if cfg.env == "prod":
        if cfg.taint_mode not in ("coarse", "value") or cfg.enforcement_mode != "enforce":
            raise RuntimeError("Production beta requires coarse or durable value taint and enforce mode")
        if not cfg.schema_lock_enforce or cfg.schema_lock_learn or not cfg.dlp_egress_enabled:
            raise RuntimeError("Production beta requires schema enforcement, no learning, and DLP enabled")
        if not cfg.upstream_url.startswith("https://"):
            raise RuntimeError("Production upstream must use HTTPS")
    data_dir = Path(os.environ.get("EVILGUM_DATA_DIR", "data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    from interceptor.project_trust import configured_project_trust
    project_trust = configured_project_trust(os.environ,cfg.upstream_url,data_dir / 'project-trust.db')
    if (data_dir / "initialized.json").exists() and any(not (data_dir / name).exists() for name in ("admin.db", "security.db", "audit.log.jsonl")):
        raise RuntimeError("Incomplete durable state; restore a verified backup")
    expected_db = "sqlite+aiosqlite:///" + str(data_dir / "admin.db").replace("\\", "/")
    if os.environ.get("DATABASE_URL", expected_db) != expected_db:
        raise RuntimeError("Production beta DATABASE_URL must point to admin.db in EVILGUM_DATA_DIR")
    cfg.audit_required = True
    cfg.legacy_rpc_enabled = cfg.env != "prod"
    session_mode = os.environ.get('MCP_UPSTREAM_STATEFUL_EXPERIMENTAL', 'false')
    if session_mode not in ('true', 'false'):
        raise RuntimeError('MCP_UPSTREAM_STATEFUL_EXPERIMENTAL must be true or false')
    session_key_file = os.environ.get('UPSTREAM_SESSION_KEY_FILE')
    if session_mode == 'true':
        if not session_key_file or cfg.mcp_upstream_protocol_version != '2025-11-25':
            raise RuntimeError('Stateful upstreams require a session key file and MCP 2025-11-25')
        if cfg.enforcement_mode != 'enforce':
            raise RuntimeError('Stateful upstreams require enforced policy')
    elif (data_dir/'upstream-sessions-required.json').exists():
        raise RuntimeError('Stateful upstream journal exists; clean up sessions before disabling the feature')
    worker_lock = SingleWorkerLock(data_dir)
    state = DurableState(data_dir / "security.db")

    if cfg.upstream_tls_verify:
        verify = ssl.create_default_context(cafile=cfg.upstream_ca_bundle)
    else:
        # Only reachable if an operator explicitly disabled verification in non-prod.
        if cfg.env == "prod":
            raise RuntimeError("Refusing to start: UPSTREAM_TLS_VERIFY=false is not allowed in prod.")
        verify = False

    if bool(cfg.client_cert) != bool(cfg.client_key):
        raise RuntimeError("CLIENT_CERT and CLIENT_KEY must be supplied together")
    if cfg.client_cert:
        if verify is False:
            raise RuntimeError("Client certificates require verified TLS")
        verify.load_cert_chain(cfg.client_cert, cfg.client_key)
    upstream_auth = None
    upstream_transport = None
    upstream_limits = httpx.Limits(max_connections=200, max_keepalive_connections=50)
    token_file = os.environ.get('UPSTREAM_BEARER_TOKEN_FILE')
    if token_file:
        from interceptor.upstream_auth import FixedEndpointBearer, FixedEndpointTransport, load_bearer_file
        upstream_auth = FixedEndpointBearer(cfg.upstream_url, load_bearer_file(token_file), token_file=token_file)
        upstream_transport = FixedEndpointTransport(cfg.upstream_url,
            httpx.AsyncHTTPTransport(verify=verify,limits=upstream_limits,trust_env=False))
    http_client = httpx.AsyncClient(
        verify=verify,
        auth=upstream_auth,
        transport=upstream_transport,
        trust_env=False,
        follow_redirects=False,
        limits=upstream_limits,
        timeout=httpx.Timeout(30.0),
    )
    # EG-06: one client serves every principal, so it never stores or sends an
    # upstream cookie in any mode (stateless or experimental stateful).
    http_client.cookies.jar.set_policy(_RejectUpstreamCookies())

    r_taint = redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)
    r_rate = redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)

    # A few seconds of caching; admin role writes invalidate immediately.
    rbac = RbacEngine(sqlalchemy_role_loader, cache_ttl=float(os.environ.get("RBAC_CACHE_TTL_SECONDS", "2")))
    action_policy_path = os.environ.get("ACTION_POLICY_PATH")
    action_policy_required = os.environ.get("ACTION_POLICY_REQUIRED", "false").lower() in ("1", "true", "yes", "on")
    if action_policy_required and not action_policy_path:
        raise RuntimeError("ACTION_POLICY_REQUIRED is enabled but ACTION_POLICY_PATH is missing")
    action_policy = ActionPolicyEngine.load(action_policy_path) if action_policy_path else ActionPolicyEngine.disabled()
    signed_paths = [os.environ.get(name) for name in ("ACTION_POLICY_MANIFEST_PATH", "ACTION_POLICY_SIGNATURE_PATH", "ACTION_POLICY_TRUST_FILE")]
    signed_required = os.environ.get("ACTION_POLICY_SIGNATURE_REQUIRED", "false")
    acceptance_required = os.environ.get("ACTION_POLICY_ACCEPTANCE_REQUIRED", "false")
    if acceptance_required not in {"true", "false"}:
        raise RuntimeError("ACTION_POLICY_ACCEPTANCE_REQUIRED must be true or false")
    if acceptance_required == "true" and signed_required != "true":
        raise RuntimeError("Policy acceptance requires mandatory signed policy")
    if signed_required not in {"true", "false"}:
        raise RuntimeError("ACTION_POLICY_SIGNATURE_REQUIRED must be true or false")
    if any(signed_paths) or signed_required == "true":
        if not action_policy_path or not all(signed_paths):
            raise RuntimeError("Signed policy requires policy, manifest, signature and pinned trust files")
        from interceptor.signed_policy import load_signed_policy
        action_policy = load_signed_policy(action_policy_path, *signed_paths, state_path=data_dir / "security.db",
                                          acceptance_required=acceptance_required == "true")
    if action_policy_required and not action_policy.enabled:
        raise RuntimeError("Required action policy is disabled")
    runtime_security = None
    runtime_enabled = os.environ.get("RUNTIME_SECURITY_ENABLED", "false")
    if os.environ.get('MANDATORY_MEDIATION_REQUIRED','false')=='true' and runtime_enabled!='true':
        raise RuntimeError('Mandatory mediation requires runtime security')
    if runtime_enabled not in {"true", "false"}:
        raise RuntimeError("RUNTIME_SECURITY_ENABLED must be true or false")
    guarded = any(b.get("require_approval") or b.get("require_delegation") or b.get("require_workflow_approval")
                  for b in action_policy.bindings.values())
    if guarded and runtime_enabled != "true":
        raise RuntimeError("Guarded action bindings require runtime security")
    # --- protection packs (config.yaml "protections"; malformed packs refuse to start) ---
    from interceptor.protection_packs import configured_protections, require_pinned
    protections = configured_protections(os.environ.get("CONFIG_PATH", "config.yaml"), data_dir / "security.db", action_policy)
    # --- end protection packs ---
    if runtime_enabled == "true":
        from interceptor.runtime_security import RuntimeSecurity
        from interceptor.approvals import ApprovalStore
        from interceptor.delegation import DelegationAuthority
        from interceptor.outcomes import OutcomeLedger
        from interceptor.coverage import GatewayAttestor
        from interceptor.provider_receipts import ProviderReceiptVerifier
        from interceptor.call_graph import CallGraph
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        import hashlib, hmac
        if cfg.enforcement_mode != "enforce" or not cfg.audit_required:
            raise RuntimeError("Runtime security requires enforcement and durable audit")
        key_path = os.environ.get("DELEGATION_SECRET_FILE")
        if not key_path:
            raise RuntimeError("DELEGATION_SECRET_FILE is required")
        delegation_secret = Path(key_path).read_bytes()
        receipt_keys_path = os.environ.get("PROVIDER_RECEIPT_KEYS_FILE")
        receipt_verifier = ProviderReceiptVerifier.from_file(receipt_keys_path) if receipt_keys_path else None
        graph_key_path = os.environ.get("CALL_GRAPH_PRIVATE_KEY_FILE")
        graph_key_id = os.environ.get("CALL_GRAPH_KEY_ID")
        graph_required = os.environ.get("CALL_GRAPH_REQUIRED", "false")
        if graph_required not in {"true", "false"}:
            raise RuntimeError("CALL_GRAPH_REQUIRED must be true or false")
        if bool(graph_key_path) != bool(graph_key_id):
            raise RuntimeError("Call graph key file and key id must be configured together")
        if graph_required == "true" and not graph_key_path:
            raise RuntimeError("CALL_GRAPH_REQUIRED needs a private key file and key id")
        call_graph = (CallGraph(data_dir / "security.db",
            Ed25519PrivateKey.from_private_bytes(Path(graph_key_path).read_bytes()), graph_key_id)
            if graph_key_path else None)
        attestation_secret = hmac.new(delegation_secret, b"evilgum-provider-attestation-v1", hashlib.sha256).digest()
        from interceptor.mediation import configured_signer
        attestor = configured_signer(os.environ, lambda: GatewayAttestor(attestation_secret))
        # Phase 38: bounded, tenant-safe telemetry queries. On by default; it acts only on
        # telemetry tools (query_metrics, promql, logql, ...). The lenient default refuses
        # queries that name another tenant or evade the tenant selector, plus runaway cost;
        # OBSERVABILITY_REQUIRE_TENANT_SELECTOR=true also demands an explicit tenant label.
        observability_guard = None
        observability = os.environ.get("OBSERVABILITY_GUARD", "on")
        if observability not in {"on", "off"}:
            raise RuntimeError("OBSERVABILITY_GUARD must be on or off")
        if observability == "on":
            from interceptor.observability_budget import ObservabilityGuard, TenantTelemetryScopeEnforcer
            observability_guard = ObservabilityGuard(scope_enforcer=TenantTelemetryScopeEnforcer(
                require_explicit_selector=os.environ.get("OBSERVABILITY_REQUIRE_TENANT_SELECTOR", "false") == "true"))
        runtime_security = RuntimeSecurity(action_policy,
            ApprovalStore(data_dir / "security.db"),
            DelegationAuthority(delegation_secret, path=data_dir / "security.db"),
            OutcomeLedger(data_dir / "security.db"), attestor=attestor, provider=cfg.upstream_url,
            receipt_verifier=receipt_verifier, call_graph=call_graph,
            workflow_approval_guard=protections.workflow if protections is not None else None,
            observability_guard=observability_guard)
        # EG-17: completion of a receipt-required tool must be provable; refuse to start otherwise.
        from interceptor.action_policy import receipt_requirement
        if receipt_verifier is None and any(receipt_requirement(binding) is not None
                                            for binding in action_policy.bindings.values()):
            raise RuntimeError("Receipt-required tools need PROVIDER_RECEIPT_KEYS_FILE")
    webhook_url = os.environ.get("WEBHOOK_URL")
    _alert_client = httpx.AsyncClient(verify=True, timeout=httpx.Timeout(5.0))

    async def alert_hook(kind: str, details: str) -> None:
        if not webhook_url:
            return
        try:
            await _alert_client.post(webhook_url, json={"type": kind, "details": details})
        except Exception as e:
            logger.error("alert dispatch failed: %s", e)

    from interceptor.identity_registry import IdentityRegistry
    audit_log = AuditLog(os.environ.get("AUDIT_LOG_PATH", str(data_dir / "audit.log.jsonl")))
    audit_governance = None
    evidence_key_path = os.environ.get("AUDIT_EVIDENCE_PRIVATE_KEY_FILE")
    evidence_key_id = os.environ.get("AUDIT_EVIDENCE_KEY_ID")
    if bool(evidence_key_path) != bool(evidence_key_id):
        raise RuntimeError("Audit evidence key file and key id must be configured together")
    if evidence_key_path:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from interceptor.audit_governance import AuditGovernance, ImmutableEvidenceStore, S3ObjectLockEvidenceStore
        retention = int(os.environ.get("AUDIT_RETENTION_DAYS", "365"))
        evidence_dir = os.environ.get("AUDIT_EVIDENCE_DIR")
        evidence_bucket = os.environ.get("AUDIT_EVIDENCE_S3_BUCKET")
        if evidence_dir and evidence_bucket:
            raise RuntimeError("Configure one audit evidence destination")
        sink = (S3ObjectLockEvidenceStore(evidence_bucket,
                prefix=os.environ.get("AUDIT_EVIDENCE_S3_PREFIX", "audit/"))
                if evidence_bucket else ImmutableEvidenceStore(evidence_dir)
                if evidence_dir else None)
        audit_governance = AuditGovernance(audit_log,
            Ed25519PrivateKey.from_private_bytes(Path(evidence_key_path).read_bytes()),
            evidence_key_id, retention, sink=sink)
    safe_fetch = None
    if cfg.safe_fetch_tools:
        from interceptor.safe_fetch import SafeFetchService
        safe_fetch = SafeFetchService(
            cfg.safe_fetch_tools,
            cfg.safe_fetch_allowed_hosts,
            timeout=cfg.safe_fetch_timeout_seconds,
            max_bytes=cfg.safe_fetch_max_bytes,
            max_pdf_pages=cfg.safe_fetch_max_pdf_pages,
            max_text_chars=cfg.safe_fetch_max_text_chars,
        )
    from interceptor.output_provenance import configured_output_provenance
    output_provenance = configured_output_provenance(os.environ, data_dir / "security.db")
    from interceptor.inventory import configured_inventory
    # INVENTORY_DB_PATH: a separate file lets an older image (which never reads it)
    # start after a rollback, since activated inventory cannot be silently disabled.
    inventory = configured_inventory(os.environ, Path(os.environ.get("INVENTORY_DB_PATH", str(data_dir / "security.db"))))
    from interceptor.workload_policy import configured_workloads
    workloads = configured_workloads(os.environ, data_dir / "security.db", audit_log)
    deps = Deps(
        verifier=verifier,
        taint=DurableTaintEngine(cfg, state, redis_client=r_taint),
        rbac=rbac,
        rate_limiter=RedisTokenBucketRateLimiter(100, 50.0, redis_client=r_rate),
        waf=SemanticWaf(analyzer=PresidioAnalyzer(), max_bytes=cfg.dlp_max_bytes,
                        dlp_enabled=cfg.dlp_egress_enabled, fail_closed=True,
                        inspect_max_bytes=cfg.waf_inspect_bytes, max_nodes=cfg.waf_max_nodes,
                        max_decode_candidates=cfg.waf_max_decode_candidates,
                        inspect_time_budget=cfg.waf_time_budget_seconds,
                        workers=cfg.waf_inspection_workers),
        schema_lock=SchemaLock.load(os.environ.get("SCHEMA_LOCK_PATH", "mcp-lock.json"), enforce=cfg.schema_lock_enforce, learn=cfg.schema_lock_learn),
        egress=EgressGuard(),
        http_client=http_client,
        macaroon=MacaroonEvaluator(root_key),
        alert_hook=alert_hook,
        admin_router=admin_router,
        audit=audit_log,
        metrics=MetricsCollector(),
        action_policy=action_policy,
        runtime_security=runtime_security,
        identity_registry=IdentityRegistry(data_dir / "security.db",
            cache_ttl=float(os.environ.get("IDENTITY_CACHE_TTL_SECONDS", "2"))),
        audit_governance=audit_governance,
        safe_fetch=safe_fetch,
        output_provenance=output_provenance,
        inventory=inventory,
        workloads=workloads,
        project_trust=project_trust if hasattr(project_trust,'check') else None,
        protections=protections,
    )
    require_pinned(protections, deps.schema_lock.locks)  # protection pack tools must be approved
    # Approved flow exceptions are parsed strictly by load_policy; each must
    # also name tools that carry an approved schema pin (fail closed).
    for rule in cfg.flow_exceptions:
        if any(tool not in deps.schema_lock.locks for tool in (rule.sink_tool, rule.source_tool)):
            raise RuntimeError("Flow exception names a tool without an approved schema pin")
    from interceptor.mode_policy import configured_mode_policy
    deps.mode_policy = configured_mode_policy(os.environ, cfg, deps, data_dir / "security.db")
    deps.schema_lock.bind_state(state)
    if (data_dir / "recovery.json").exists():
        deps.verifier.required_recovery_epoch = json.loads((data_dir / "recovery.json").read_text())["epoch"]

    async def readiness():
        state.quarantined()
        from interceptor.admin import engine
        from sqlalchemy import text
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1 FROM tenant_roles LIMIT 1"))
    deps.readiness_check = readiness

    @asynccontextmanager
    async def lifespan(app):
        worker_lock.acquire()
        session_reaper = None
        outcome_task = None
        try:
            # Blocking durable writes (intent ledger, call graph, inventory) run on
            # worker threads and share commits; asyncio's default pool scales with
            # the CPU count (6 threads on 2 vCPUs), which would cap that sharing.
            from concurrent.futures import ThreadPoolExecutor
            blocking_threads = int(os.environ.get("GATEWAY_BLOCKING_THREADS", "32"))
            if not 4 <= blocking_threads <= 256:
                raise RuntimeError("GATEWAY_BLOCKING_THREADS must be 4..256")
            asyncio.get_running_loop().set_default_executor(
                ThreadPoolExecutor(max_workers=blocking_threads, thread_name_prefix="gateway-blocking"))
            epoch_file = data_dir / "recovery.json"
            if not epoch_file.exists():
                raise RuntimeError("Initialize a fresh data volume using python -m interceptor.recovery init; do not reuse old session tokens")
            deps.verifier.required_recovery_epoch = json.loads(epoch_file.read_text())["epoch"]
            if not deps.verifier.required_recovery_epoch:
                raise RuntimeError("Invalid deployment epoch")
            if session_mode == 'true':
                from interceptor.upstream_sessions import configured_sessions, close_upstream_session
                deps.upstream_sessions = configured_sessions(data_dir, cfg.upstream_url,
                    deps.verifier.required_recovery_epoch, session_key_file)
                async def close_session(sid):
                    await close_upstream_session(http_client, cfg, sid)
                async def reap_sessions():
                    while True:
                        try:
                            failures = await deps.upstream_sessions.reap(close_session)
                            if failures:
                                logger.error('Some upstream sessions require operator cleanup: %d', failures)
                        except Exception:
                            logger.exception('Upstream session cleanup failed')
                        await asyncio.sleep(60)
                session_reaper = asyncio.create_task(reap_sessions())
            if (data_dir / "initialized.json").exists() and any(not (data_dir / name).exists() for name in ("admin.db", "security.db", "audit.log.jsonl")):
                raise RuntimeError("Incomplete durable state; restore a verified backup")
            deps.audit = AuditLog(deps.audit.path)
            if deps.audit_governance is not None:
                deps.audit_governance.audit = deps.audit
            deps.schema_lock.bind_state(state)
            await init_db()
            # EG-10: once per data volume, roles that could read every approved resource
            # and prompt before explicit read grants keep exactly that reach (recorded).
            from interceptor.admin import migrate_read_grants
            await migrate_read_grants(deps.schema_lock, data_dir / "read-grants-migration.json", deps.audit)
            deps.waf.analyzer.find("Startup health check")
            await r_rate.ping()
            deps.audit.append({"outcome": "startup", "policy": "durable-coarse",
                               **({"flow_exceptions": [rule.as_dict() for rule in cfg.flow_exceptions]}
                                  if cfg.flow_exceptions else {})})
            (data_dir / "initialized.json").write_text('{"initialized":true}')
            if deps.runtime_security is not None:
                # EG-17: scheduled reconciliation of overdue provider outcomes (audit, alert
                # hook, metrics). It never contacts the provider and never replays an action.
                from interceptor.outcome_reconciler import OutcomeReconciler, run_forever, settings as outcome_settings
                schedule = outcome_settings(os.environ)
                outcome_task = asyncio.create_task(run_forever(
                    OutcomeReconciler(deps.runtime_security, audit=deps.audit, stale_after=schedule["stale_after"]),
                    schedule["interval"], deps.alert_hook, deps.metrics))
            yield
        finally:
            if outcome_task is not None:
                outcome_task.cancel()
                try:
                    await outcome_task
                except asyncio.CancelledError:
                    pass
            if session_reaper is not None:
                session_reaper.cancel()
                try:
                    await session_reaper
                except asyncio.CancelledError:
                    pass
                try:
                    failures = await asyncio.wait_for(deps.upstream_sessions.reap(close_session, all_sessions=True), timeout=30)
                    if failures:
                        logger.error('Upstream sessions require operator cleanup: %d', failures)
                except Exception:
                    logger.exception('Upstream session cleanup did not complete')
            await http_client.aclose()
            await _alert_client.aclose()
            await deps.taint.close()
            await deps.rate_limiter.close()
            # Flush and close the audit log (group commit) before releasing the lock.
            try:
                if deps.audit is not None and hasattr(deps.audit, "close"):
                    deps.audit.close()
            except Exception:
                logger.exception("Audit log did not close cleanly")
            # Finish queued store writes and close their connections (folds the
            # write-ahead logs into the database files) before releasing the lock.
            from interceptor import group_commit
            group_commit.close_all()
            worker_lock.close()

    app = create_app(cfg, deps, lifespan=lifespan)
    # /metrics (Prometheus), /healthz and /readyz are registered by create_app.
    # NOTE: scrape /metrics from inside the mesh; don't expose it publicly.
    return app


# Build eagerly for `uvicorn interceptor.app:app` (fail fast on bad config).
# Tests set GATEWAY_SKIP_AUTOBUILD=1 and call build_production_app() directly.
app = None
if os.environ.get("GATEWAY_SKIP_AUTOBUILD") != "1":
    app = build_production_app()
