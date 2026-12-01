"""Tests for Phase 38 — Observability Query Budgets & Telemetry Bounding (DEVOPS-011).

Verifies query cost estimation, mandatory tenant scoping, cross-tenant denial,
and cumulative resource budgets for telemetry queries.
"""

import pytest

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.observability_budget import (
    CrossTenantTelemetryAccessDeniedError,
    ObservabilityGuard,
    ObservabilityBudgetHarness,
    QueryCostEstimate,
    TelemetryBudgetExceededError,
    TelemetryQueryCostEstimator,
    TelemetryQueryCostExceededError,
    TelemetryQueryTooComplexError,
    TelemetryQueryBudgetTracker,
    TenantTelemetryScopeEnforcer,
)
from interceptor.runtime_security import RuntimeSecurity


class DummyOutcomes:
    def intend(self, intent_id, tenant_id, payload):
        pass

    def apply(self, outcome_id, intent_id, state):
        pass


class DummyDelegations:
    def verify_chain(self, token):
        return []


class MockPrincipal:
    def __init__(self, tenant_id: str, agent_id: str = "agent-devops", session_id: str = "sess-1"):
        self.tenant_id = tenant_id
        self.agent_id = agent_id
        self.session_id = session_id


def test_bounded_tenant_query_allowed():
    estimator = TelemetryQueryCostEstimator()
    scope_enforcer = TenantTelemetryScopeEnforcer()
    budget_tracker = TelemetryQueryBudgetTracker(default_budget=100.0)
    guard = ObservabilityGuard(estimator, scope_enforcer, budget_tracker)

    principal = MockPrincipal("tenant-alpha")
    query_params = {
        "query": 'rate(http_requests_total{tenant="tenant-alpha", app="billing"}[5m])',
        "range": "1h",
        "step": "60s",
    }

    estimate = guard.enforce_telemetry_query(principal, "query_metrics", query_params)

    assert estimate.cost_units > 0
    assert estimate.cost_units < 5.0
    assert estimate.estimated_points == 60
    assert budget_tracker.get_current_usage("tenant-alpha") == estimate.cost_units


def test_cross_tenant_query_rejected_fail_closed():
    guard = ObservabilityGuard()
    principal = MockPrincipal("tenant-alpha")

    # 1. Direct cross-tenant query targeting tenant-beta
    query_params = {
        "query": 'rate(http_requests_total{tenant="tenant-beta", app="core"}[5m])',
        "range": "1h",
    }
    with pytest.raises(CrossTenantTelemetryAccessDeniedError) as exc_info:
        guard.enforce_telemetry_query(principal, "query_metrics", query_params)
    assert "Cross-tenant query rejected" in str(exc_info.value)
    assert "tenant-beta" in str(exc_info.value)

    # 2. Structured parameter targeting tenant-beta
    with pytest.raises(CrossTenantTelemetryAccessDeniedError):
        guard.enforce_telemetry_query(
            principal,
            "query_logs",
            {"query": 'rate(http_requests_total{tenant="tenant-alpha"}[5m])', "tenant": "tenant-beta"},
        )

    # 3. Evasive regex on tenant selector
    evasive_params = {
        "query": 'rate(http_requests_total{tenant=~"tenant-.*"}[5m])',
        "range": "1h",
    }
    with pytest.raises(CrossTenantTelemetryAccessDeniedError) as exc_info:
        guard.enforce_telemetry_query(principal, "query_metrics", evasive_params)
    assert "Evasive tenant operator" in str(exc_info.value)


def test_missing_tenant_filter_enforced():
    guard = ObservabilityGuard()
    principal = MockPrincipal("tenant-alpha")

    # 1. Missing tenant inside matcher
    query_missing = {
        "query": 'rate(http_requests_total{app="core", env="prod"}[5m])',
        "range": "1h",
    }
    with pytest.raises(CrossTenantTelemetryAccessDeniedError) as exc_info:
        guard.enforce_telemetry_query(principal, "query_metrics", query_missing)
    assert "lacks mandatory tenant scope selector" in str(exc_info.value)

    # 2. Bare metric without matchers
    query_bare = {
        "query": 'http_requests_total',
        "range": "1h",
    }
    with pytest.raises(CrossTenantTelemetryAccessDeniedError) as exc_info:
        guard.enforce_telemetry_query(principal, "query_metrics", query_bare)
    assert "Unscoped global query prohibited" in str(exc_info.value)


def test_unbounded_time_horizon_rejected():
    estimator = TelemetryQueryCostEstimator(max_lookback_seconds=7 * 86400)
    guard = ObservabilityGuard(estimator=estimator)
    principal = MockPrincipal("tenant-alpha")

    query_params = {
        "query": 'rate(http_requests_total{tenant="tenant-alpha"}[5m])',
        "range": "30d",  # 30 days > 7 days
    }
    with pytest.raises(TelemetryQueryTooComplexError) as exc_info:
        guard.enforce_telemetry_query(principal, "query_metrics", query_params)
    assert "exceeds maximum permitted lookback" in str(exc_info.value)


def test_excessive_resolution_data_points_rejected():
    estimator = TelemetryQueryCostEstimator(max_points_per_query=5_000)
    guard = ObservabilityGuard(estimator=estimator)
    principal = MockPrincipal("tenant-alpha")

    query_params = {
        "query": 'rate(http_requests_total{tenant="tenant-alpha"}[5m])',
        "range": "24h",   # 86400s
        "step": "5s",     # 17,280 points > 5,000 max points
    }
    with pytest.raises(TelemetryQueryCostExceededError) as exc_info:
        guard.enforce_telemetry_query(principal, "query_metrics", query_params)
    assert "Estimated resolution data points" in str(exc_info.value)


def test_high_cardinality_wildcard_regex_rejected():
    estimator = TelemetryQueryCostEstimator(max_single_query_cost=20.0)
    guard = ObservabilityGuard(estimator=estimator)
    principal = MockPrincipal("tenant-alpha")

    query_params = {
        "query": 'rate(http_requests_total{tenant="tenant-alpha", service=~".*", user=~".*"}[5m])',
        "range": "6h",
        "step": "30s",
    }
    with pytest.raises(TelemetryQueryCostExceededError) as exc_info:
        guard.enforce_telemetry_query(principal, "query_metrics", query_params)
    assert "Query cost" in str(exc_info.value)
    assert "exceeds maximum single-query limit" in str(exc_info.value)


def test_cumulative_tenant_budget_exhaustion():
    tracker = TelemetryQueryBudgetTracker(default_budget=30.0, window_seconds=3600)
    guard = ObservabilityGuard(budget_tracker=tracker)

    p_alpha = MockPrincipal("tenant-alpha")
    p_beta = MockPrincipal("tenant-beta")

    query_alpha = {
        "query": 'rate(http_requests_total{tenant="tenant-alpha"}[5m])',
        "range": "6h",
        "step": "60s",  # cost ~ 5 units
    }

    # Execute queries until budget is exhausted
    for _ in range(6):
        guard.enforce_telemetry_query(p_alpha, "query_metrics", query_alpha)

    # Next query exceeds budget
    with pytest.raises(TelemetryBudgetExceededError) as exc_info:
        guard.enforce_telemetry_query(p_alpha, "query_metrics", query_alpha)
    assert "Cumulative telemetry budget exceeded for tenant 'tenant-alpha'" in str(exc_info.value)

    # Tenant-beta's budget is isolated and untouched
    query_beta = {
        "query": 'rate(http_requests_total{tenant="tenant-beta"}[5m])',
        "range": "1h",
        "step": "60s",
    }
    est_beta = guard.enforce_telemetry_query(p_beta, "query_metrics", query_beta)
    assert est_beta.cost_units > 0
    assert tracker.get_current_usage("tenant-beta") == est_beta.cost_units


def test_gateway_runtime_security_integration(tmp_path):
    policy_doc = {
        "version": "1.0",
        "enabled": True,
        "rules": [
            {
                "tenant": "tenant-alpha",
                "agent": "agent-devops",
                "tool": "query_metrics",
                "actions": ["telemetry:read"],
                "resources": [{"cluster": "*"}],
                "effect": "allow",
            }
        ],
        "bindings": {
            "query_metrics": {
                "static_action": "telemetry:read",
                "resources": {"cluster": "cluster"},
            }
        },
    }
    policy = ActionPolicyEngine(policy_doc)
    approvals = ApprovalStore(str(tmp_path / "approvals.db"))
    delegations = DummyDelegations()
    outcomes = DummyOutcomes()
    guard = ObservabilityGuard()

    runtime = RuntimeSecurity(
        policy, approvals, delegations, outcomes, observability_guard=guard
    )

    principal = MockPrincipal("tenant-alpha")

    # 1. Cross-tenant query blocked at gateway dispatch, as a policy denial (ValueError):
    #    the proxy answers "Runtime authorization denied", not a 503 storage fault.
    blocked_element = {
        "params": {
            "name": "query_metrics",
            "arguments": {
                "cluster": "prod",
                "query": 'rate(http_requests_total{tenant="tenant-beta"}[5m])',
            },
        }
    }
    with pytest.raises(ValueError, match="telemetry query denied: CrossTenantTelemetryAccessDeniedError"):
        runtime.before_dispatch(principal, blocked_element, {}, [])

    # 2. Legitimate query permitted
    allowed_element = {
        "params": {
            "name": "query_metrics",
            "arguments": {
                "cluster": "prod",
                "query": 'rate(http_requests_total{tenant="tenant-alpha"}[5m])',
                "range": "1h",
            },
        }
    }
    intent_id, _ = runtime.before_dispatch(principal, allowed_element, {}, [])
    assert intent_id is not None


def test_end_to_end_telemetry_isolation_harness():
    harness = ObservabilityBudgetHarness()
    results = harness.run_acceptance_suite()

    assert results["verified"] is True
    assert results["safe_queries_executed"] >= 1
    assert results["cross_tenant_blocked"] >= 1
    assert results["unbounded_lookback_blocked"] >= 1
    assert results["cardinality_explosion_blocked"] >= 1
    assert results["budget_exhaustion_blocked"] >= 1



def test_gateway_builder_switches_the_guard_on_by_default():
    """Phase 38 is live in every gateway with runtime security unless explicitly switched off."""
    from pathlib import Path
    source = Path(__file__).resolve().parents[1].joinpath("interceptor", "app.py").read_text(encoding="utf-8")
    assert 'os.environ.get("OBSERVABILITY_GUARD", "on")' in source
    assert "observability_guard=observability_guard" in source
    lenient = TenantTelemetryScopeEnforcer(require_explicit_selector=False)
    # Lenient default: an unscoped query of the workspace's own data is allowed ...
    assert lenient.enforce_tenant_scope({"query": "up"}, "eg" + "a" * 18)["tenant"] == "eg" + "a" * 18
    # ... while naming another tenant or evading the selector is refused.
    for query in ('up{tenant="other"}', 'up{tenant=~".*"}'):
        with pytest.raises(CrossTenantTelemetryAccessDeniedError):
            lenient.enforce_tenant_scope({"query": query}, "eg" + "a" * 18)
