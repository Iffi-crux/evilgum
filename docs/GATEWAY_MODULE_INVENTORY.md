# Gateway source inventory

This inventory lists every Python module in `interceptor/` and mechanically searches for direct imports in `proxy.py` and tests. Direct import is not proof a control is active; no direct test import does not mean untested. Indirect routes and deployments require separate review. This inventory is not a claim that every module is demonstrated.

| Module | Gateway linkage search | Direct test import search |
| --- | --- | --- |
| `__init__.py` | Not a direct import; indirect use not assessed | No direct-import test identified |
| `action_policy.py` | Not a direct import; indirect use not assessed | `test_action_policy.py`, `test_github_adapter.py`, `test_phase07_delegated_identities.py` |
| `adapter_security.py` | Not a direct import; indirect use not assessed | `test_phase08_ssrf_tool_output.py`, `test_phase09_dns_rebinding.py`, `test_phase8_adapters.py` |
| `admin.py` | Not a direct import; indirect use not assessed | No direct-import test identified |
| `app.py` | Not a direct import; indirect use not assessed | No direct-import test identified |
| `approvals.py` | Direct import | `test_phase07_delegated_identities.py`, `test_phase16_workloads.py`, `test_phase3_approvals.py` |
| `audit.py` | Not a direct import; indirect use not assessed | `test_phase03_audit_governance.py`, `test_phase1_reliability.py`, `test_v6_audit.py` |
| `audit_governance.py` | Not a direct import; indirect use not assessed | `test_phase03_audit_governance.py` |
| `auth.py` | Direct import | `test_phase01_identity_governance.py`, `test_phase06_oauth.py`, `test_phase12_output_provenance.py` |
| `call_graph.py` | Not a direct import; indirect use not assessed | `test_phase04_call_graph.py`, `test_phase07_delegated_identities.py` |
| `cli.py` | Not a direct import; indirect use not assessed | No direct-import test identified |
| `config.py` | Direct import | `test_github_adapter.py`, `test_phase05_compatibility.py`, `test_phase06_oauth.py` |
| `coverage.py` | Not a direct import; indirect use not assessed | `test_phase11_mediation.py`, `test_phase2_coverage.py`, `test_review_regressions.py` |
| `delegation.py` | Not a direct import; indirect use not assessed | `test_phase07_delegated_identities.py`, `test_phase16_workloads.py`, `test_phase4_delegation.py` |
| `durable_state.py` | Not a direct import; indirect use not assessed | `test_phase1_reliability.py` |
| `egress_guard.py` | Direct import | No direct-import test identified |
| `fleet.py` | Not a direct import; indirect use not assessed | `test_phase9_fleet.py`, `test_review_regressions.py` |
| `github_adapter.py` | Not a direct import; indirect use not assessed | `test_github_adapter.py`, `test_phase11_mediation.py`, `test_phase16_workloads.py` |
| `identity_registry.py` | Direct import | `test_phase01_identity_governance.py`, `test_phase07_delegated_identities.py`, `test_phase16_workloads.py` |
| `input_schema.py` | Not a direct import; indirect use not assessed | `test_input_schema_boundary.py` |
| `inventory.py` | Not a direct import; indirect use not assessed | `test_phase15_inventory.py`, `test_phase16_workloads.py` |
| `kms.py` | Not a direct import; indirect use not assessed | `test_v6_kms.py` |
| `mcp_transport.py` | Direct import | `test_phase05_compatibility.py`, `test_phase06_oauth.py` |
| `mediation.py` | Not a direct import; indirect use not assessed | `test_github_adapter.py`, `test_phase11_mediation.py`, `test_phase16_workloads.py` |
| `metrics.py` | Not a direct import; indirect use not assessed | `test_v6_observability.py` |
| `mode_policy.py` | Not a direct import; indirect use not assessed | `test_phase13_mode_policy.py`, `test_phase15_inventory.py`, `test_phase16_workloads.py` |
| `oauth_resource.py` | Direct import | No direct-import test identified |
| `outcomes.py` | Not a direct import; indirect use not assessed | `test_phase07_delegated_identities.py`, `test_phase16_workloads.py`, `test_phase5_outcomes.py` |
| `output_provenance.py` | Direct import | `test_phase12_output_provenance.py`, `test_phase13_mode_policy.py`, `test_phase14_threat_model.py` |
| `pdf_worker.py` | Not a direct import; indirect use not assessed | No direct-import test identified |
| `pinned_https.py` | Not a direct import; indirect use not assessed | `test_phase08_ssrf_tool_output.py`, `test_phase09_dns_rebinding.py`, `test_signed_policy_and_transport.py` |
| `provider_receipts.py` | Not a direct import; indirect use not assessed | `test_github_adapter.py`, `test_phase04_call_graph.py`, `test_phase16_workloads.py` |
| `proxy.py` | Not a direct import; indirect use not assessed | `test_beta_gates.py` |
| `rate_limiter.py` | Direct import | No direct-import test identified |
| `rbac.py` | Direct import | `test_beta_gates.py`, `test_v6_enterprise.py` |
| `recovery.py` | Not a direct import; indirect use not assessed | `test_phase1_reliability.py` |
| `runtime_admin.py` | Direct import | No direct-import test identified |
| `runtime_security.py` | Not a direct import; indirect use not assessed | `test_phase07_delegated_identities.py`, `test_phase16_workloads.py`, `test_runtime_security.py` |
| `safe_fetch.py` | Direct import | `test_phase08_ssrf_tool_output.py` |
| `schema_lock.py` | Direct import | `test_beta_gates.py`, `test_github_adapter.py`, `test_input_schema_boundary.py` |
| `security_storage.py` | Not a direct import; indirect use not assessed | No direct-import test identified |
| `signed_policy.py` | Not a direct import; indirect use not assessed | `test_signed_policy_and_transport.py` |
| `supply_chain.py` | Not a direct import; indirect use not assessed | `test_phase7_supply_chain.py`, `test_review_regressions.py`, `test_signed_policy_and_transport.py` |
| `taint.py` | Direct import | `test_phase6_dataflow.py`, `test_v6_enterprise.py` |
| `threat_model.py` | Not a direct import; indirect use not assessed | `test_phase14_threat_model.py` |
| `workload_policy.py` | Direct import | `test_phase16_workloads.py` |
