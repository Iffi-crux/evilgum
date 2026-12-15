# Phase 38 — Observability Query Budgets & Telemetry Bounding (DEVOPS-011)

## Objective & Threat Model

With the proliferation of autonomous AI SRE and DevOps agents connected via Model Context
Protocol (MCP) to enterprise observability platforms (Prometheus, OpenTelemetry, Loki,
Elasticsearch, Datadog), teams experience severe telemetry degradation and backend brownouts
due to uncontrolled, broad queries (`DEVOPS-011`).

Traditional request-rate limiters (e.g., token-bucket limiting 5 queries/sec) are fundamentally
insufficient for observability workloads:
1. **Asymmetric Query Cost**: A single query requesting 90 days of high-resolution metric data
   (e.g., `rate(http_requests_total[90d])` with `step=1s`) or scanning unindexed logs with
   wildcard regex matchers (`{app=~".*"}`) can consume hundreds of CPU seconds and gigabytes of
   backend memory, crippling observability infrastructure.
2. **Cardinality Explosion**: Agents autonomously generating multi-dimensional queries across
   unconstrained label combinations trigger cardinality explosion on time-series backends.
3. **Cross-Tenant Telemetry Leakage**: In shared or multi-tenant observability infrastructure,
   agents must be strictly confined to their tenant's logs, metrics, and traces. Unvalidated
   query selectors can access neighboring tenant telemetry or omit tenant filters entirely.
4. **Cumulative Budget Exhaustion**: While individual queries might pass a basic size check,
   rapid bursts of moderately expensive queries can drain tenant telemetry quotas and overwhelm
   backend query queues.

Phase 38 establishes **pre-execution query complexity bounding, strict tenant scoping, and
cumulative resource budgets** for all telemetry queries routed through the EvilGum gateway.

---

## Core Security Controls & Architecture

### 1. Pre-Execution Query Cost Estimation (`TelemetryQueryCostEstimator`)
- Calculates a multidimensional cost estimate before dispatching queries to backend observability engines:
  - **Time Horizon Bounding**: Computes query time duration. Enforces a maximum allowed lookback
    (e.g. 24 hours for real-time diagnostic agents, default max 7 days).
  - **Data Point & Resolution Modeling**: Combines duration and `step` resolution to estimate
    expected points per series ($points = duration / step$). Rejects resolutions generating
    unbounded points.
  - **Complexity & Cardinality Multipliers**: Analyzes label matchers and regex patterns. High-cardinality
    wildcard regexes (`.*`, `.+`) or missing specific service filters apply exponential cost penalties.
  - **Result Size Limits**: Bounds maximum allowed records/points returned per query (e.g. max 5,000 points).
- If estimated cost exceeds the single-query threshold, the query is blocked fail-closed with
  `TelemetryQueryCostExceededError`.

### 2. Mandatory Tenant Telemetry Scoping (`TenantTelemetryScopeEnforcer`)
- Guarantees strict multi-tenant boundary isolation across all observability tools (`query_metrics`,
  `query_logs`, `query_traces`, `promql`, `logql`):
  - **Mandatory Tenant Selector**: Validates that queries strictly include the caller's authorized
    tenant coordinate (`tenant == principal.tenant_id` or `tenant_id == ...`).
  - **Cross-Tenant Prevention**: If a query references a different tenant, or attempts label evasion
    via regex (e.g. `tenant=~"tenant-.*"`), it is immediately denied fail-closed with
    `CrossTenantTelemetryAccessDeniedError`.
  - **Deterministic Tenant Injection**: For structured query interfaces, the enforcer injects or
    overrides tenant parameters authoritatively from the validated principal credentials.

### 3. Cumulative Tenant Resource Budgets (`TelemetryQueryBudgetTracker`)
- Implements a sliding-window token budget tracking cumulative query cost units per tenant (e.g.,
  1,000 cost units per hour).
- Each executed query deducts its estimated cost from the tenant's remaining budget.
- Once depleted, subsequent queries fail closed with `TelemetryBudgetExceededError` until the budget
  window refills.

### 4. Gateway Integration & Isolated Telemetry Harness (`ObservabilityGuard` & `ObservabilityBudgetHarness`)
- Integrated into `RuntimeSecurity.before_dispatch` to enforce tenant scope and cost budgets
  prior to gateway forwarding.
- Comprehensive end-to-end harness simulating an isolated multi-tenant telemetry backend:
  - Exercises bounded vs unbounded queries.
  - Exercises cross-tenant query attempts.
  - Exercises rapid query sequences exhausting tenant budgets.
  - Verifies zero backend exhaustion and 100% tenant boundary compliance, fulfilling the acceptance check:
    > *"Run broad/expensive queries against isolated telemetry and assert tenant scope plus resource budgets."*

---

## Verification Plan

1. **Focused Test Suite (`tests/test_phase38_observability_budgets.py`)**:
   - `test_bounded_tenant_query_allowed`: Safe, well-scoped query within budget executes cleanly.
   - `test_cross_tenant_query_rejected_fail_closed`: Query attempting to access another tenant's logs/metrics is blocked.
   - `test_missing_tenant_filter_enforced`: Query omitting tenant selector is rejected or securely scoped.
   - `test_unbounded_time_horizon_rejected`: Lookback exceeding maximum threshold is blocked.
   - `test_high_cardinality_regex_complexity_rejected`: Wildcard regex matcher triggering cost explosion is blocked.
   - `test_excessive_resolution_data_points_rejected`: High-frequency step over broad range is blocked.
   - `test_cumulative_tenant_budget_exhaustion`: Series of queries consuming tenant budget throttles subsequent calls.
   - `test_gateway_runtime_security_integration`: Verifies gateway blocks expensive / cross-tenant queries at dispatch.
   - `test_end_to_end_telemetry_isolation_harness`: Full simulation matching acceptance check.

2. **Full Regression Suite**:
   - Run combined test suite across all 38 phases (Phases 27 through 38).

