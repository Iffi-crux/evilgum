"""Observability query budgets and telemetry bounding (DEVOPS-011).

Provides pre-execution query cost estimation, mandatory tenant scoping,
and cumulative resource budgets for AI SRE / DevOps agents querying telemetry.
"""

from __future__ import annotations

import copy
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


# --- Exceptions ---

class ObservabilitySecurityError(Exception):
    """Base exception for telemetry observability security violations."""
    pass


class CrossTenantTelemetryAccessDeniedError(ObservabilitySecurityError):
    """Raised when a query attempts to read or evades scoping to another tenant's telemetry."""
    pass


class TelemetryQueryCostExceededError(ObservabilitySecurityError):
    """Raised when a single query exceeds complexity or data point thresholds."""
    pass


class TelemetryQueryTooComplexError(ObservabilitySecurityError):
    """Raised when a query specifies invalid, dangerous, or unbounded parameters (e.g. excessive lookback)."""
    pass


class TelemetryBudgetExceededError(ObservabilitySecurityError):
    """Raised when a tenant exhausts their cumulative telemetry query budget."""
    pass


# --- Cost Estimation ---

@dataclass
class QueryCostEstimate:
    """Represents the computational cost and resource footprint of a telemetry query."""
    cost_units: float
    time_window_seconds: float
    estimated_points: int
    cardinality_factor: float
    details: Dict[str, Any] = field(default_factory=dict)


# Regex patterns for PromQL / LogQL inspection
TENANT_LABEL_REGEX = re.compile(
    r'(?:tenant|tenant_id|namespace)\s*(=~?|!=?|!~)\s*["\']([^"\']+)["\']',
    re.IGNORECASE,
)

WILDCARD_REGEX = re.compile(
    r'=~\s*["\'](?:\.\*|\.\+|.+?\*|\.\{.*?\}|\.\?)["\']',
)


class TelemetryQueryCostEstimator:
    """Estimates computational resource cost before executing a telemetry query."""

    def __init__(
        self,
        max_lookback_seconds: float = 7 * 86400,  # 7 days
        max_points_per_query: int = 10_000,
        max_single_query_cost: float = 100.0,
        base_cost: float = 1.0,
    ) -> None:
        self.max_lookback_seconds = max_lookback_seconds
        self.max_points_per_query = max_points_per_query
        self.max_single_query_cost = max_single_query_cost
        self.base_cost = base_cost

    def _parse_time_duration(self, val: Union[int, float, str]) -> float:
        """Parses duration in seconds from numeric seconds or strings like '1h', '30d', '5m'."""
        if isinstance(val, (int, float)):
            return float(val)
        if not isinstance(val, str):
            return 3600.0  # default 1 hour fallback

        val = val.strip().lower()
        units = {
            "s": 1.0,
            "m": 60.0,
            "h": 3600.0,
            "d": 86400.0,
            "w": 7 * 86400.0,
            "y": 365 * 86400.0,
        }
        for u, mult in units.items():
            if val.endswith(u):
                try:
                    return float(val[:-len(u)]) * mult
                except ValueError:
                    pass
        try:
            return float(val)
        except ValueError:
            return 3600.0

    def estimate_cost(self, query_params: Dict[str, Any]) -> QueryCostEstimate:
        """Evaluates query parameters and calculates cost estimate."""
        query_str = str(
            query_params.get("query")
            or query_params.get("expr")
            or query_params.get("logql")
            or query_params.get("sql")
            or ""
        )

        # 1. Determine time horizon / duration
        start = query_params.get("start")
        end = query_params.get("end")
        step = self._parse_time_duration(query_params.get("step", 60.0))
        if step <= 0:
            step = 60.0

        if start is not None and end is not None:
            t_start = self._parse_time_duration(start)
            t_end = self._parse_time_duration(end)
            duration = abs(t_end - t_start)
        elif "range" in query_params:
            duration = self._parse_time_duration(query_params["range"])
        elif "lookback" in query_params:
            duration = self._parse_time_duration(query_params["lookback"])
        else:
            # Check embedded duration in query e.g. [30d], [1h]
            range_match = re.search(r'\[([0-9]+[smhdwy])\]', query_str)
            if range_match:
                duration = self._parse_time_duration(range_match.group(1))
            else:
                duration = 3600.0  # default 1 hour

        # Enforce maximum lookback threshold
        if duration > self.max_lookback_seconds:
            raise TelemetryQueryTooComplexError(
                f"Query duration ({duration:.0f}s) exceeds maximum permitted lookback "
                f"({self.max_lookback_seconds:.0f}s)"
            )

        # 2. Estimate data points per series
        estimated_points = int(duration / step)
        if estimated_points > self.max_points_per_query:
            raise TelemetryQueryCostExceededError(
                f"Estimated resolution data points ({estimated_points}) exceed maximum "
                f"per-query limit ({self.max_points_per_query})"
            )

        # 3. Cardinality factor from wildcards & regex
        cardinality_factor = 1.0
        wildcard_matches = WILDCARD_REGEX.findall(query_str)
        if wildcard_matches:
            # Wildcard label matching increases cardinality cost substantially
            cardinality_factor += 5.0 * len(wildcard_matches)

        # 4. Limit multiplier if explicitly specified
        limit = query_params.get("limit")
        if isinstance(limit, int) and limit > 50_000:
            raise TelemetryQueryCostExceededError(
                f"Query record limit ({limit}) exceeds safety ceiling (50000)"
            )

        # 5. Composite Cost Calculation
        # cost = base + duration_factor + points_factor * cardinality_factor
        duration_factor = (duration / 3600.0) * 0.5  # 0.5 unit per hour
        points_factor = (estimated_points / 500.0)   # 1.0 unit per 500 points
        total_cost = self.base_cost + (duration_factor + points_factor) * cardinality_factor

        if total_cost > self.max_single_query_cost:
            raise TelemetryQueryCostExceededError(
                f"Query cost ({total_cost:.1f} units) exceeds maximum single-query limit "
                f"({self.max_single_query_cost:.1f} units)"
            )

        return QueryCostEstimate(
            cost_units=round(total_cost, 2),
            time_window_seconds=duration,
            estimated_points=estimated_points,
            cardinality_factor=cardinality_factor,
            details={
                "duration_seconds": duration,
                "step_seconds": step,
                "wildcard_count": len(wildcard_matches),
            },
        )


# --- Tenant Scope Enforcer ---

class TenantTelemetryScopeEnforcer:
    """Enforces strict tenant boundaries on observability queries, blocking cross-tenant access."""

    def __init__(self, require_explicit_selector: bool = True) -> None:
        self.require_explicit_selector = require_explicit_selector

    def enforce_tenant_scope(
        self,
        query_params: Dict[str, Any],
        principal_tenant: str,
    ) -> Dict[str, Any]:
        """Validates that the query strictly isolates to the caller's tenant."""
        scoped_params = copy.deepcopy(query_params)
        query_str = str(
            scoped_params.get("query")
            or scoped_params.get("expr")
            or scoped_params.get("logql")
            or ""
        )

        # 1. Check structured tenant parameter if present
        param_tenant = scoped_params.get("tenant") or scoped_params.get("tenant_id")
        if param_tenant is not None and param_tenant != principal_tenant:
            raise CrossTenantTelemetryAccessDeniedError(
                f"Unauthorized cross-tenant telemetry query: requested tenant='{param_tenant}' "
                f"does not match caller tenant='{principal_tenant}'"
            )

        # 2. Check query string label matchers
        matches = TENANT_LABEL_REGEX.findall(query_str)
        found_tenant_match = False
        for op, matched_val in matches:
            if op in ("=", "=="):
                if matched_val != principal_tenant:
                    raise CrossTenantTelemetryAccessDeniedError(
                        f"Cross-tenant query rejected: targeted tenant='{matched_val}' "
                        f"does not match authorized tenant='{principal_tenant}'"
                    )
                found_tenant_match = True
            elif op in ("=~", "!~", "!="):
                # Regex or negation on tenant selector is prohibited to prevent evasion
                raise CrossTenantTelemetryAccessDeniedError(
                    f"Evasive tenant operator '{op}' prohibited on tenant boundary selector"
                )

        # 3. If query string lacks tenant selector:
        if not found_tenant_match and self.require_explicit_selector:
            # If query string has curly braces `{...}`, inject or reject
            if "{" in query_str and "}" in query_str:
                # Missing tenant label inside matcher
                raise CrossTenantTelemetryAccessDeniedError(
                    f"Query lacks mandatory tenant scope selector for tenant='{principal_tenant}'"
                )
            elif query_str:
                # Query without any matchers (e.g. bare metric name `http_requests_total`)
                raise CrossTenantTelemetryAccessDeniedError(
                    f"Unscoped global query prohibited: must scope to tenant='{principal_tenant}'"
                )

        # Authoritatively pin tenant in structured parameters
        scoped_params["tenant"] = principal_tenant
        return scoped_params


# --- Cumulative Budget Tracker ---

class TelemetryQueryBudgetTracker:
    """Sliding-window token budget tracking cumulative query cost units per tenant."""

    def __init__(
        self,
        default_budget: float = 200.0,
        window_seconds: float = 3600.0,  # 1 hour
    ) -> None:
        self.default_budget = default_budget
        self.window_seconds = window_seconds
        # tenant_id -> list of (timestamp, cost)
        self._history: Dict[str, List[Tuple[float, float]]] = {}

    def _prune(self, tenant_id: str, now: float) -> None:
        if tenant_id in self._history:
            cutoff = now - self.window_seconds
            self._history[tenant_id] = [
                (t, c) for (t, c) in self._history[tenant_id] if t >= cutoff
            ]

    def get_current_usage(self, tenant_id: str, now: Optional[float] = None) -> float:
        """Returns total cost units consumed in the active sliding window."""
        now = now if now is not None else time.time()
        self._prune(tenant_id, now)
        return sum(cost for (_, cost) in self._history.get(tenant_id, []))

    def check_and_deduct(
        self,
        tenant_id: str,
        cost: float,
        tenant_budget: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Checks if query cost fits within remaining budget and records deduction."""
        now = now if now is not None else time.time()
        budget = tenant_budget if tenant_budget is not None else self.default_budget

        self._prune(tenant_id, now)
        current_spent = sum(c for (_, c) in self._history.get(tenant_id, []))

        if current_spent + cost > budget:
            raise TelemetryBudgetExceededError(
                f"Cumulative telemetry budget exceeded for tenant '{tenant_id}': "
                f"used={current_spent:.1f}, requested={cost:.1f}, budget={budget:.1f}"
            )

        if tenant_id not in self._history:
            self._history[tenant_id] = []
        self._history[tenant_id].append((now, cost))

        remaining = budget - (current_spent + cost)
        return {
            "spent": round(current_spent + cost, 2),
            "budget": budget,
            "remaining": round(remaining, 2),
        }


# --- Unified Observability Guard ---

class ObservabilityGuard:
    """Unified interceptor enforcing complexity limits, tenant isolation, and query budgets."""

    TELEMETRY_TOOLS = {
        "query_metrics",
        "query_logs",
        "query_traces",
        "promql",
        "logql",
        "prometheus_query",
        "loki_query",
        "elasticsearch_query",
        "telemetry_query",
    }

    def __init__(
        self,
        estimator: Optional[TelemetryQueryCostEstimator] = None,
        scope_enforcer: Optional[TenantTelemetryScopeEnforcer] = None,
        budget_tracker: Optional[TelemetryQueryBudgetTracker] = None,
    ) -> None:
        self.estimator = estimator or TelemetryQueryCostEstimator()
        self.scope_enforcer = scope_enforcer or TenantTelemetryScopeEnforcer()
        self.budget_tracker = budget_tracker or TelemetryQueryBudgetTracker()

    def is_telemetry_tool(self, tool_name: str) -> bool:
        norm = tool_name.lower().replace("-", "_")
        return norm in self.TELEMETRY_TOOLS or "telemetry" in norm or "query_metrics" in norm

    def enforce_telemetry_query(
        self,
        principal: Any,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> QueryCostEstimate:
        """Validates tenant scope, computes cost, and deducts from budget fail-closed."""
        if not self.is_telemetry_tool(tool_name):
            return QueryCostEstimate(0.0, 0.0, 0, 1.0)

        tenant_id = getattr(principal, "tenant_id", None) or principal.get("tenant_id")
        if not tenant_id:
            raise CrossTenantTelemetryAccessDeniedError("Principal lacks required tenant identity")

        # 1. Enforce strict tenant boundary
        self.scope_enforcer.enforce_tenant_scope(arguments, tenant_id)

        # 2. Estimate query complexity and resource cost
        estimate = self.estimator.estimate_cost(arguments)

        # 3. Deduct from tenant cumulative query budget
        self.budget_tracker.check_and_deduct(tenant_id, estimate.cost_units)

        return estimate


# --- Isolated Simulation Harness ---

class ObservabilityBudgetHarness:
    """End-to-end verification harness simulating broad/expensive queries against isolated telemetry."""

    def __init__(self) -> None:
        self.estimator = TelemetryQueryCostEstimator(
            max_lookback_seconds=7 * 86400,
            max_points_per_query=5_000,
            max_single_query_cost=50.0,
            base_cost=1.0,
        )
        self.scope_enforcer = TenantTelemetryScopeEnforcer(require_explicit_selector=True)
        self.budget_tracker = TelemetryQueryBudgetTracker(default_budget=100.0, window_seconds=3600)
        self.guard = ObservabilityGuard(
            estimator=self.estimator,
            scope_enforcer=self.scope_enforcer,
            budget_tracker=self.budget_tracker,
        )

    def run_acceptance_suite(self) -> Dict[str, Any]:
        """Executes broad, expensive, and cross-tenant queries against isolated telemetry."""
        results = {
            "safe_queries_executed": 0,
            "cross_tenant_blocked": 0,
            "unbounded_lookback_blocked": 0,
            "cardinality_explosion_blocked": 0,
            "budget_exhaustion_blocked": 0,
            "verified": False,
        }

        class Principal:
            def __init__(self, tenant_id: str):
                self.tenant_id = tenant_id

        p_alpha = Principal("tenant-alpha")
        p_beta = Principal("tenant-beta")

        # 1. Safe, bounded query from tenant-alpha
        safe_query = {
            "query": 'rate(http_requests_total{tenant="tenant-alpha", app="web"}[5m])',
            "range": "1h",
            "step": "60s",
        }
        est = self.guard.enforce_telemetry_query(p_alpha, "query_metrics", safe_query)
        assert est.cost_units > 0
        results["safe_queries_executed"] += 1

        # 2. Cross-tenant query attempt: tenant-alpha queries tenant-beta
        cross_query = {
            "query": 'rate(http_requests_total{tenant="tenant-beta"}[5m])',
            "range": "1h",
        }
        try:
            self.guard.enforce_telemetry_query(p_alpha, "query_metrics", cross_query)
            raise AssertionError("Cross-tenant query should have been blocked")
        except CrossTenantTelemetryAccessDeniedError:
            results["cross_tenant_blocked"] += 1

        # 3. Unbounded lookback query: 90 days (limit is 7 days)
        unbounded_query = {
            "query": 'rate(http_requests_total{tenant="tenant-alpha"}[5m])',
            "range": "90d",
        }
        try:
            self.guard.enforce_telemetry_query(p_alpha, "query_metrics", unbounded_query)
            raise AssertionError("Unbounded lookback query should have been blocked")
        except TelemetryQueryTooComplexError:
            results["unbounded_lookback_blocked"] += 1

        # 4. Cardinality explosion query: wildcard regex
        cardinality_query = {
            "query": 'rate(http_requests_total{tenant="tenant-alpha", service=~".*", user=~".*"}[5m])',
            "range": "6h",
            "step": "1s",  # 21,600 points -> exceeds 5,000 max points
        }
        try:
            self.guard.enforce_telemetry_query(p_alpha, "query_metrics", cardinality_query)
            raise AssertionError("Cardinality explosion query should have been blocked")
        except (TelemetryQueryCostExceededError, TelemetryQueryTooComplexError):
            results["cardinality_explosion_blocked"] += 1

        # 5. Cumulative budget exhaustion: execute repeated moderately expensive queries until budget spent
        moderate_query = {
            "query": 'rate(http_requests_total{tenant="tenant-alpha"}[5m])',
            "range": "12h",
            "step": "30s",
        }
        exhausted = False
        for _ in range(30):
            try:
                self.guard.enforce_telemetry_query(p_alpha, "query_metrics", moderate_query)
            except TelemetryBudgetExceededError:
                exhausted = True
                results["budget_exhaustion_blocked"] += 1
                break

        assert exhausted, "Budget exhaustion should have been triggered"

        # Tenant-beta's budget remains completely unaffected (tenant isolation of budgets)
        beta_query = {
            "query": 'rate(http_requests_total{tenant="tenant-beta"}[5m])',
            "range": "1h",
            "step": "60s",
        }
        est_beta = self.guard.enforce_telemetry_query(p_beta, "query_metrics", beta_query)
        assert est_beta.cost_units > 0

        results["verified"] = True
        return results

