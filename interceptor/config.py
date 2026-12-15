"""
Single source of truth for gateway policy and configuration (AG-10).

The V5 codebase split policy across three places that disagreed:
  * hardcoded SOURCES/TRANSFORMS/SINKS sets in proxy.py
  * config.yaml (read only by the Rust build)
  * rbac.json (read only by the Rust build)

That "split brain" meant the deployed Python engine and the Rust engine
enforced *different* security policies. This module makes ONE typed policy
object the authority for the whole Python gateway, loaded from config.yaml
plus environment overrides. Nothing hardcodes a tool list anymore.
"""
from __future__ import annotations

import os
import json
import math
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Set, Optional, Any

import yaml

logger = logging.getLogger("gateway.config")


class Capability(str, Enum):
    """
    A tool is classified by what it can DO, not by a hand-maintained name list.
    A single tool may hold several capabilities (fetch_url both READS external
    data and can EXFILTRATE via its URL, so it is SOURCE *and* NET_EGRESS).
    """
    SOURCE = "source"          # ingests sensitive / attacker-influenced data
    TRANSFORM = "transform"    # pure, no side effects
    NET_EGRESS = "net_egress"  # can send data off-box (http, fetch, webhook)
    SHELL = "shell"            # can execute commands
    FS_WRITE = "fs_write"      # can write the filesystem
    STATE_WRITE = "state_write"  # can mutate durable state (db_write, messaging)


# Any of these capabilities makes a tool a SINK for information-flow purposes:
# data reaching such a tool has left the trust boundary.
SINK_CAPABILITIES: Set[Capability] = {
    Capability.NET_EGRESS,
    Capability.SHELL,
    Capability.FS_WRITE,
    Capability.STATE_WRITE,
}

# Default classification for tools this gateway knows about. Operators extend
# this via config.yaml -> tools.capabilities. Crucially, fetch_url is tagged
# NET_EGRESS (it was a "source" in V5, which made it a free exfil channel).
DEFAULT_CAPABILITIES: Dict[str, Set[Capability]] = {
    "read_file":          {Capability.SOURCE},
    "read_email":         {Capability.SOURCE},
    "db_read":            {Capability.SOURCE},
    "fetch_url":          {Capability.SOURCE, Capability.NET_EGRESS},
    "calculate_math":     {Capability.TRANSFORM},
    "format_json":        {Capability.TRANSFORM},
    "regex_match":        {Capability.TRANSFORM},
    "execute_bash":       {Capability.SHELL, Capability.NET_EGRESS},
    "http_post":          {Capability.NET_EGRESS},
    "send_slack_message": {Capability.NET_EGRESS, Capability.STATE_WRITE},
    "db_write":           {Capability.STATE_WRITE},
}


@dataclass
class PolicyConfig:
    # --- transport / identity ---
    env: str = "prod"
    kms_provider: str = "local"
    jwt_alg: str = "RS256"
    jwt_secret: Optional[str] = None          # HS* only, dev only
    jwt_public_key: Optional[str] = None       # RS*/ES* PEM
    jwt_jwks_url: Optional[str] = None          # enterprise SSO: IdP .well-known/jwks.json
    jwt_jwks_ttl: float = 600.0                 # JWKS cache TTL (seconds)
    jwt_audience: str = "mcp-gateway"
    jwt_issuer: str = "mcp-gateway-idp"
    admin_scope: str = "mcp.admin"
    delegation_exchange_scope: str = "mcp.delegate"
    require_tenant_claim: bool = False  # Legacy embedded callers; prod loader enables it.

    # --- gateway-owned safe fetch (MCP-009) ---
    safe_fetch_tools: Dict[str, str] = field(default_factory=dict)
    safe_fetch_allowed_hosts: Set[str] = field(default_factory=set)
    safe_fetch_timeout_seconds: float = 10.0
    safe_fetch_max_bytes: int = 1_048_576
    safe_fetch_max_pdf_pages: int = 32
    safe_fetch_max_text_chars: int = 100_000

    # --- upstream ---
    upstream_url: str = "https://mock-mcp-backend:9090/rpc"
    upstream_tls_verify: bool = True
    upstream_ca_bundle: Optional[str] = None   # path to CA bundle for pinning
    client_cert: Optional[str] = None
    client_key: Optional[str] = None

    # --- limits ---
    max_body_bytes: int = 1_048_576            # 1 MB, enforced on bytes READ
    # Signature inspection of tool arguments and replies (bytes of text,
    # independent of the DLP window). Over a limit, content is refused with the
    # specific limit named; it is never passed uninspected.
    waf_inspect_bytes: int = 262_144
    waf_max_nodes: int = 65_536
    waf_max_decode_candidates: int = 16_384
    waf_time_budget_seconds: float = 2.0
    waf_inspection_workers: int = 4
    reject_batch_on_any_denial: bool = True

    # --- taint ---
    taint_ttl_seconds: int = 3600              # 1h, not the V5 24h
    default_deny_unclassified_sinks: bool = True
    # EG-13: give a call with a verified task claim (eg_task in the gateway-verified
    # JWT) its own taint scope. Off: every call uses the principal scope (sid).
    task_isolation: bool = False
    taint_mode: str = "coarse"                 # "coarse" (call-graph) or "value" (value-level IFC, AG-05 deep)
    taint_min_token_len: int = 6               # shortest source token we fingerprint
    taint_max_tokens: int = 20_000             # minimum fingerprint budget per value; above its budget the session saturates (fail closed)
    taint_fingerprints_per_byte: float = 1.0   # byte-aware budget: max(taint_max_tokens, size * this), see taint.py
    taint_max_fingerprints: int = 400_000      # hard ceiling of any one value's budget (a ~1 MB reply saturates)
    taint_max_join_tokens: int = 4             # longest run of consecutive tokens joined into one fingerprint
    taint_max_short_join_tokens: int = 16      # longer runs are joined only when every piece is shorter than taint_min_token_len
    taint_max_session_fingerprints: int = 1_000_000   # durable per-session cap; above it the session saturates
    taint_state_retention_seconds: int = 86_400       # durable taint of sessions idle this long may be pruned (>= max token lifetime)
    # Customer-approved value-flow exceptions (see flow_exceptions.py); value mode only.
    flow_exceptions: tuple = ()

    # --- DLP (AG-14) ---
    dlp_egress_enabled: bool = True
    dlp_max_bytes: int = 262_144               # NER window; above it fail-closed DLP withholds

    # --- protocol (AG-19) ---
    method_allowlist_enforce: bool = True
    mcp_allowed_origins: Set[str] = field(default_factory=set)
    mcp_max_response_bytes: int = 1_048_576
    mcp_upstream_timeout_seconds: float = 30.0
    mcp_upstream_protocol_version: str = "2025-11-25"
    audit_required: bool = False   # production builder enables durable intent logging
    legacy_rpc_enabled: bool = True

    # --- OAuth 2.1 protected-resource boundary (HTTP /mcp only) ---
    oauth_protected_resource_enabled: bool = False
    oauth_resource_uri: Optional[str] = None
    oauth_authorization_servers: tuple[str, ...] = ()
    oauth_scopes_supported: Set[str] = field(default_factory=set)
    oauth_base_scopes: Set[str] = field(default_factory=set)
    oauth_tool_scopes: Dict[str, Set[str]] = field(default_factory=dict)

    # --- enforcement mode (OBS/ROLLOUT) ---
    # "enforce": block on any denial (default). "shadow": compute every decision
    # and record what it WOULD block, but let traffic through (safe rollout /
    # tuning). "off": no security checks (transparent passthrough — use only to
    # isolate the gateway during an incident).
    enforcement_mode: str = "enforce"
    metrics_enabled: bool = True               # expose Prometheus /metrics

    # --- schema lock ---
    schema_lock_enforce: bool = True
    schema_lock_learn: bool = False            # auto-pin first-seen when True
    # EG-24: a call to a high-impact tool (any sink capability, or unclassified
    # under default deny) whose matched upstream observation is older than this
    # re-observes the upstream listing first; if that refresh is unavailable the
    # call fails closed. Must be finite, > 0 and <= SCHEMA_PIN_MAX_AGE_LIMIT.
    schema_pin_max_age_seconds: float = 300.0

    # --- macaroons ---
    macaroon_required: bool = False            # if True, missing macaroon is a denial

    # --- classification ---
    capabilities: Dict[str, Set[Capability]] = field(
        default_factory=lambda: {k: set(v) for k, v in DEFAULT_CAPABILITIES.items()})

    def classify(self, tool_name: str) -> Set[Capability]:
        """Capabilities for a tool. Unknown tools return an empty set; callers
        apply default-deny for sinks so an unenumerated tool is never a free
        egress channel (AG-05)."""
        return self.capabilities.get(tool_name, set())

    def is_sink(self, tool_name: str) -> bool:
        caps = self.classify(tool_name)
        if caps & SINK_CAPABILITIES:
            return True
        # Unknown tool + default-deny => treat as a sink (fail closed).
        if not caps and self.default_deny_unclassified_sinks:
            return True
        return False

    def is_source(self, tool_name: str) -> bool:
        return Capability.SOURCE in self.classify(tool_name)


SCHEMA_PIN_MAX_AGE_LIMIT = 86_400.0   # one day: a longer window is not a freshness control


def validate_pin_max_age(value: Any) -> float:
    """EG-24: the maximum observation age of high-impact pins; fail closed on nonsense."""
    if (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value)
            or not 0 < value <= SCHEMA_PIN_MAX_AGE_LIMIT):
        raise ValueError(f"schema_pin_max_age_seconds must be > 0 and <= {SCHEMA_PIN_MAX_AGE_LIMIT:g}")
    return float(value)


def _bool_env(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def load_policy(config_path: str = "config.yaml") -> PolicyConfig:
    raw: Dict[str, Any] = {}
    try:
        with open(config_path, "r") as f:
            raw = yaml.safe_load(f) or {}
    except FileNotFoundError:
        logger.warning("config.yaml not found; using built-in defaults + env")

    cfg = PolicyConfig()

    # Start from defaults, then layer config.yaml capability overrides.
    caps: Dict[str, Set[Capability]] = {k: set(v) for k, v in DEFAULT_CAPABILITIES.items()}
    tools = raw.get("tools", {}) or {}
    for name in tools.get("sources", []) or []:
        caps.setdefault(name, set()).add(Capability.SOURCE)
    for name in tools.get("transforms", []) or []:
        caps.setdefault(name, set()).add(Capability.TRANSFORM)
    for name in tools.get("sinks", []) or []:
        # A bare "sink" in legacy config maps to NET_EGRESS unless capabilities say more.
        caps.setdefault(name, set()).add(Capability.NET_EGRESS)
    for name, cap_list in (tools.get("capabilities", {}) or {}).items():
        caps.setdefault(name, set()).update(Capability(c) for c in cap_list)
    cfg.capabilities = caps

    up = raw.get("upstream_mcp", {}) or {}
    cfg.upstream_url = os.environ.get("UPSTREAM_MCP_URL", up.get("url", cfg.upstream_url))

    sec = raw.get("security", {}) or {}
    cfg.schema_lock_enforce = _bool_env("SCHEMA_LOCK_ENFORCE", sec.get("enforce_schema_lock", True))
    cfg.schema_lock_learn = _bool_env("SCHEMA_LOCK_LEARN", False)
    try:
        cfg.schema_pin_max_age_seconds = float(os.environ.get(
            "SCHEMA_PIN_MAX_AGE_SECONDS", sec.get("schema_pin_max_age_seconds", cfg.schema_pin_max_age_seconds)))
    except (TypeError, ValueError):
        raise ValueError("SCHEMA_PIN_MAX_AGE_SECONDS must be a number of seconds") from None
    validate_pin_max_age(cfg.schema_pin_max_age_seconds)

    # Identity (env is authoritative; secrets never come from the repo).
    cfg.env = os.environ.get("GATEWAY_ENV", "prod")
    cfg.kms_provider = os.environ.get("GATEWAY_KMS_PROVIDER", "local")
    cfg.jwt_alg = os.environ.get("GATEWAY_JWT_ALG", "RS256")
    cfg.jwt_secret = os.environ.get("GATEWAY_JWT_SECRET")
    cfg.jwt_public_key = os.environ.get("GATEWAY_JWT_PUBLIC_KEY")
    cfg.jwt_jwks_url = os.environ.get("GATEWAY_JWT_JWKS_URL")
    cfg.jwt_jwks_ttl = float(os.environ.get("GATEWAY_JWT_JWKS_TTL", cfg.jwt_jwks_ttl))
    cfg.jwt_audience = os.environ.get("GATEWAY_JWT_AUDIENCE", cfg.jwt_audience)
    cfg.jwt_issuer = os.environ.get("GATEWAY_JWT_ISSUER", cfg.jwt_issuer)
    cfg.admin_scope = os.environ.get("GATEWAY_ADMIN_SCOPE", cfg.admin_scope)
    tenant_setting = os.environ.get("GATEWAY_REQUIRE_TENANT", "true" if cfg.env == "prod" else "false").lower()
    if tenant_setting not in {"true", "false"}:
        raise ValueError("GATEWAY_REQUIRE_TENANT must be true or false")
    cfg.require_tenant_claim = tenant_setting == "true"

    # Transport
    cfg.upstream_tls_verify = _bool_env("UPSTREAM_TLS_VERIFY", True)
    cfg.upstream_ca_bundle = os.environ.get("UPSTREAM_CA_BUNDLE")
    cfg.client_cert = os.environ.get("CLIENT_CERT")
    cfg.client_key = os.environ.get("CLIENT_KEY")

    cfg.macaroon_required = _bool_env("MACAROON_REQUIRED", False)
    cfg.taint_ttl_seconds = int(os.environ.get("TAINT_TTL_SECONDS", cfg.taint_ttl_seconds))
    cfg.taint_mode = os.environ.get("TAINT_MODE", cfg.taint_mode)
    task_isolation = os.environ.get("TASK_ISOLATION", "off").strip().lower()
    if task_isolation not in ("off", "signed"):
        raise ValueError("TASK_ISOLATION must be 'off' or 'signed'")
    cfg.task_isolation = task_isolation == "signed"
    cfg.taint_max_tokens =int(os.environ.get("TAINT_MAX_TOKENS", cfg.taint_max_tokens))
    cfg.taint_fingerprints_per_byte = float(os.environ.get("TAINT_FINGERPRINTS_PER_BYTE", cfg.taint_fingerprints_per_byte))
    cfg.taint_max_fingerprints = int(os.environ.get("TAINT_MAX_FINGERPRINTS", cfg.taint_max_fingerprints))
    cfg.taint_max_join_tokens = int(os.environ.get("TAINT_MAX_JOIN_TOKENS", cfg.taint_max_join_tokens))
    cfg.taint_max_short_join_tokens = int(os.environ.get(
        "TAINT_MAX_SHORT_JOIN_TOKENS", cfg.taint_max_short_join_tokens))
    cfg.taint_max_session_fingerprints = int(os.environ.get(
        "TAINT_MAX_SESSION_FINGERPRINTS", cfg.taint_max_session_fingerprints))
    cfg.taint_state_retention_seconds = int(os.environ.get(
        "TAINT_STATE_RETENTION_SECONDS", cfg.taint_state_retention_seconds))
    if (cfg.taint_max_tokens <= 0 or cfg.taint_fingerprints_per_byte < 0 or cfg.taint_max_fingerprints <= 0
            or not 1 <= cfg.taint_max_join_tokens <= 16
            or not 0 <= cfg.taint_max_short_join_tokens <= 32 or cfg.taint_max_session_fingerprints <= 0
            or cfg.taint_state_retention_seconds < 3600):
        raise ValueError("Invalid taint fingerprint or retention settings")
    cfg.dlp_egress_enabled = _bool_env("DLP_EGRESS_ENABLED", cfg.dlp_egress_enabled)
    cfg.dlp_max_bytes = int(os.environ.get("DLP_MAX_BYTES", cfg.dlp_max_bytes))
    cfg.waf_inspect_bytes = int(os.environ.get("WAF_INSPECT_BYTES", cfg.waf_inspect_bytes))
    cfg.waf_max_nodes = int(os.environ.get("WAF_MAX_NODES", cfg.waf_max_nodes))
    cfg.waf_max_decode_candidates = int(os.environ.get("WAF_MAX_DECODE_CANDIDATES", cfg.waf_max_decode_candidates))
    cfg.waf_time_budget_seconds = float(os.environ.get("WAF_TIME_BUDGET_SECONDS", cfg.waf_time_budget_seconds))
    cfg.waf_inspection_workers = int(os.environ.get("WAF_INSPECTION_WORKERS", cfg.waf_inspection_workers))
    if (cfg.dlp_max_bytes <= 0 or not 1 <= cfg.waf_inspect_bytes <= 16 * 1024 * 1024
            or cfg.waf_max_nodes <= 0 or cfg.waf_max_decode_candidates < 0
            or not 0 < cfg.waf_time_budget_seconds <= 60 or not 1 <= cfg.waf_inspection_workers <= 64):
        raise ValueError("Invalid DLP/WAF inspection limits")
    cfg.method_allowlist_enforce = _bool_env("METHOD_ALLOWLIST_ENFORCE", cfg.method_allowlist_enforce)
    cfg.mcp_allowed_origins = {origin.strip() for origin in os.environ.get("MCP_ALLOWED_ORIGINS", "").split(",") if origin.strip()}
    cfg.mcp_max_response_bytes = int(os.environ.get("MCP_MAX_RESPONSE_BYTES", cfg.mcp_max_response_bytes))
    cfg.mcp_upstream_timeout_seconds = float(os.environ.get("MCP_UPSTREAM_TIMEOUT_SECONDS", cfg.mcp_upstream_timeout_seconds))
    cfg.mcp_upstream_protocol_version = os.environ.get(
        "MCP_UPSTREAM_PROTOCOL_VERSION", cfg.mcp_upstream_protocol_version)
    if cfg.mcp_max_response_bytes <= 0 or cfg.mcp_upstream_timeout_seconds <= 0:
        raise ValueError("MCP response limit and timeout must be positive")
    if cfg.mcp_upstream_protocol_version not in {"2025-11-25", "2026-07-28"}:
        raise ValueError("MCP_UPSTREAM_PROTOCOL_VERSION must be 2025-11-25 or 2026-07-28")

    cfg.oauth_protected_resource_enabled = _bool_env("OAUTH_PROTECTED_RESOURCE_ENABLED", False)
    cfg.oauth_resource_uri = os.environ.get("OAUTH_RESOURCE_URI")
    cfg.oauth_authorization_servers = tuple(
        x.strip() for x in os.environ.get("OAUTH_AUTHORIZATION_SERVERS", "").split(",") if x.strip())
    cfg.oauth_scopes_supported = {
        x for x in os.environ.get("OAUTH_SCOPES_SUPPORTED", "").replace(",", " ").split() if x}
    cfg.oauth_base_scopes = {
        x for x in os.environ.get("OAUTH_BASE_SCOPES", "").replace(",", " ").split() if x}
    raw_tool_scopes = os.environ.get("OAUTH_TOOL_SCOPES_JSON", "{}") or "{}"
    try:
        parsed_tool_scopes = json.loads(raw_tool_scopes)
        if not isinstance(parsed_tool_scopes, dict):
            raise ValueError
        cfg.oauth_tool_scopes = {
            str(tool): set(scopes) for tool, scopes in parsed_tool_scopes.items()
            if isinstance(tool, str) and isinstance(scopes, list)
            and all(isinstance(scope, str) for scope in scopes)
        }
        if len(cfg.oauth_tool_scopes) != len(parsed_tool_scopes):
            raise ValueError
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError("OAUTH_TOOL_SCOPES_JSON must map tool names to scope arrays") from exc
    cfg.delegation_exchange_scope = os.environ.get(
        "GATEWAY_DELEGATION_SCOPE", cfg.delegation_exchange_scope).strip()
    if not cfg.delegation_exchange_scope or any(ch.isspace() for ch in cfg.delegation_exchange_scope):
        raise ValueError("GATEWAY_DELEGATION_SCOPE must be one nonempty scope token")

    raw_safe_fetch = os.environ.get("SAFE_FETCH_TOOLS_JSON", "{}") or "{}"
    try:
        parsed_safe_fetch = json.loads(raw_safe_fetch)
        if (not isinstance(parsed_safe_fetch, dict)
                or any(not isinstance(tool, str) or not tool
                       or not isinstance(path, str) or not path
                       for tool, path in parsed_safe_fetch.items())):
            raise ValueError
        cfg.safe_fetch_tools = dict(parsed_safe_fetch)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError("SAFE_FETCH_TOOLS_JSON must map tool names to dotted URL argument paths") from exc
    cfg.safe_fetch_allowed_hosts = {
        host.strip() for host in os.environ.get("SAFE_FETCH_ALLOWED_HOSTS", "").split(",") if host.strip()
    }
    cfg.safe_fetch_timeout_seconds = float(os.environ.get(
        "SAFE_FETCH_TIMEOUT_SECONDS", cfg.safe_fetch_timeout_seconds))
    cfg.safe_fetch_max_bytes = int(os.environ.get("SAFE_FETCH_MAX_BYTES", cfg.safe_fetch_max_bytes))
    cfg.safe_fetch_max_pdf_pages = int(os.environ.get(
        "SAFE_FETCH_MAX_PDF_PAGES", cfg.safe_fetch_max_pdf_pages))
    cfg.safe_fetch_max_text_chars = int(os.environ.get(
        "SAFE_FETCH_MAX_TEXT_CHARS", cfg.safe_fetch_max_text_chars))
    if cfg.safe_fetch_tools and not cfg.safe_fetch_allowed_hosts:
        raise ValueError("SAFE_FETCH_ALLOWED_HOSTS is required when safe fetch tools are configured")
    if (not 0 < cfg.safe_fetch_timeout_seconds <= 30
            or not 1 <= cfg.safe_fetch_max_bytes <= 8 * 1024 * 1024
            or not 1 <= cfg.safe_fetch_max_pdf_pages <= 256
            or not 1 <= cfg.safe_fetch_max_text_chars <= 1_000_000):
        raise ValueError("Safe fetch bounds are invalid")
    for tool_name in cfg.safe_fetch_tools:
        cfg.capabilities.setdefault(tool_name, set()).update(
            {Capability.SOURCE, Capability.NET_EGRESS})
    from interceptor.oauth_resource import validate_oauth_config
    validate_oauth_config(cfg)
    cfg.enforcement_mode = os.environ.get("GATEWAY_ENFORCEMENT_MODE", cfg.enforcement_mode).lower()
    cfg.metrics_enabled = _bool_env("GATEWAY_METRICS_ENABLED", cfg.metrics_enabled)

    taint_section = raw.get("taint", {})
    if taint_section is None:
        taint_section = {}
    if not isinstance(taint_section, dict) or set(taint_section) - {"flow_exceptions"}:
        raise ValueError("config taint section supports only flow_exceptions")
    cfg.flow_exceptions = load_flow_exceptions(taint_section.get("flow_exceptions"), cfg)

    return cfg


def load_flow_exceptions(raw_rules: Any, cfg: PolicyConfig) -> tuple:
    """Parse approved flow exceptions; any malformed or inapplicable rule stops
    startup (fail closed) instead of being skipped."""
    from interceptor.flow_exceptions import parse_rules
    rules = parse_rules(raw_rules)
    if rules and cfg.taint_mode != "value":
        raise ValueError("Flow exceptions require value taint mode")
    for rule in rules:
        if not cfg.is_sink(rule.sink_tool) or not cfg.classify(rule.sink_tool):
            raise ValueError("Flow exception sink tool %r is not a classified sink" % rule.sink_tool)
        if not cfg.is_source(rule.source_tool):
            raise ValueError("Flow exception source tool %r is not a classified source" % rule.source_tool)
    return rules
