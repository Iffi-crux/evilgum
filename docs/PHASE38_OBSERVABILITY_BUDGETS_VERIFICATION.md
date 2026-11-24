# Phase 38 local verification — 7 November 2026

Command prefix: `.phase01-venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase38_observability_budgets.py --tb=short | 9 passed, 1 warning, 0.76s |
| tests/test_phase27_revocation.py tests/test_phase28_independent_effects.py tests/test_phase29_adversarial_eval.py tests/test_phase30_shadow_agents.py tests/test_phase31_bypass_guard.py tests/test_phase32_containment_timing.py tests/test_phase33_oauth_redirect.py tests/test_phase34_workflow_approval.py tests/test_phase35_schema_compatibility.py tests/test_phase36_deployment_defaults.py tests/test_phase37_kubernetes_secrets.py tests/test_phase38_observability_budgets.py --tb=short | 99 passed, 1 warning, 11.19s |

Both commands exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- **Pre-Execution Query Cost Estimator (`interceptor/observability_budget.py::TelemetryQueryCostEstimator`)**:
  - `estimate_cost`: Evaluates time duration, step resolution, estimated points ($duration / step$), and label cardinality multipliers before query execution.
  - Lookback Bounding: Automatically identifies and parses duration strings (`30d`, `12h`, `5m`) and range parameters, rejecting lookbacks exceeding `max_lookback_seconds` (e.g. 7 days) fail-closed with `TelemetryQueryTooComplexError`.
  - Resolution & Data Point Limits: Enforces maximum estimated points per series (default 10,000 points), blocking high-frequency queries over broad time horizons with `TelemetryQueryCostExceededError`.
  - Cardinality & Wildcard Penalty: Identifies broad regex matchers (`=~".*"`, `=~".+"`), scaling the cardinality factor and rejecting expensive queries exceeding the single-query cost threshold (`max_single_query_cost`).

- **Mandatory Tenant Telemetry Scope Enforcer (`interceptor/observability_budget.py::TenantTelemetryScopeEnforcer`)**:
  - `enforce_tenant_scope`: Inspects PromQL, LogQL, and structured parameters to verify that every query strictly confines itself to the caller's authorized tenant identifier (`tenant == principal.tenant_id`).
  - Cross-Tenant Query Blocking: Any query targeting a foreign tenant (e.g. `tenant="tenant-beta"` from `tenant-alpha`) is blocked fail-closed with `CrossTenantTelemetryAccessDeniedError`.
  - Evasion & Wildcard Denial: Regex matchers (`tenant=~"..."`) or negative matchers (`tenant!="..."`) on the tenant boundary selector are explicitly rejected to prevent tenant isolation bypasses.
  - Unscoped Query Enforcement: Unscoped global queries (e.g. bare metric expressions without tenant labels) are blocked fail-closed.

- **Cumulative Tenant Query Budget Tracker (`interceptor/observability_budget.py::TelemetryQueryBudgetTracker`)**:
  - Implements a multi-tenant sliding-window token budget (default 200.0 cost units per hour).
  - Automatically deduplicates and prunes expired cost entries.
  - Rejects queries exceeding remaining quota with `TelemetryBudgetExceededError`, protecting backend observability systems against burst brownouts.
  - Multi-Tenant Isolation: Verifies that exhausting one tenant's budget does not affect neighboring tenants.

- **Gateway Runtime Integration & Simulation Harness (`interceptor/observability_budget.py::ObservabilityGuard` & `ObservabilityBudgetHarness`)**:
  - `RuntimeSecurity.before_dispatch`: Rejects cross-tenant and cost-prohibitive queries only when an observability guard has been explicitly injected. The production app builder does not currently construct or inject this guard, and runtime security is disabled by default.
  - `ObservabilityBudgetHarness.run_acceptance_suite`: Simulates an isolated multi-tenant observability backend, running broad, expensive, and cross-tenant queries and asserting tenant boundary isolation and resource budgets, directly satisfying research acceptance check `DEVOPS-011`.

## Roadmap Completion Status
- Phase 38 is the 38th and final phase of the EvilGum 38-Phase Engineering Roadmap.
- These results establish the listed local tests, not deployment or production enforcement of all 38 phases. The production builder does not currently wire the Phase 38 observability guard, and its runtime-security gate is disabled by default. Real integration, configuration and deployment acceptance remain open.

