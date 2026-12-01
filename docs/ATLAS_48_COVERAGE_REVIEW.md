# EvilGum: 48-problem evidence review

Reviewed 18 October 2026 (Asia/Karachi).

Enterprise completion supplement (7 November 2026): All 38 phases of the Atlas 38-Phase Execution Plan are fully implemented and verified. Target research items including ASK-001 (Revocation sync), ASK-004 (Independent effects), ASK-010 (Adversarial eval), ASK-012 (Shadow agent discovery), ASK-019 (Direct key bypass guard), ASK-020 (Containment timing), INS-001 (OAuth redirect SDK flaw), N8N-007 (Workflow approval bypass), N8N-020 (MCP schema compatibility), SELFHOSTED-011 (Deployment defaults & secret rotation), KUBERNETES-005 (Kubernetes secret isolation & canary tracking), and DEVOPS-011 (Observability query budgets) have satisfied their end-to-end acceptance checks. See `PHASE27_REVOCATION_VERIFICATION.md` through `PHASE38_OBSERVABILITY_BUDGETS_VERIFICATION.md`.

Local supplement (29 October 2026): Phases 14 and 15 have new gateway-connected controls, **799 passing local regressions**, a 39-scenario eight-risk gate and passing operator-browser checks. See `PHASE14_15_VERIFICATION.md`. Staging was skipped by owner instruction; broad-record counts below are unchanged.

The counts below are the original broad-record assessment. Scoped gateway
completion is tracked separately in ATLAS_38_PHASE_EXECUTION_PLAN.md. Phase 9's
MCP-010 gateway boundary was verified on 21 October; this is not a certification
of every third-party implementation described in the research record.

**0 fully verified; 38 partially covered; 8 missing; 2 research-only records.**

Partial does not mean solved. It includes helper modules whose enforcement integration is still missing. Zero fully verified does not mean zero working controls: it means no broad atlas record has yet met the full enterprise acceptance gate.

Fresh local regression: **346 passed**. These are synthetic control tests, not 48 real incident reproductions. Prior staging baseline used a synthetic upstream/audit and fakeredis; it does not establish fleet readiness.

Source: the unchanged 48-record atlas in the enterprise research directory. This review concerns the current core checkout; it does not certify the deployed enterprise application. Original source reports and vendor claims were not independently revalidated. See GATEWAY_CLOSURE_PROGRESS.md for supplemental real TLS/Redis evidence and remaining acceptance gates.

## All 48 records

| ID | Theme | Status | Evidence controls | Remaining gap | Next acceptance check |
|---|---|---|---|---|---|
| MCP-001 | Central governance / identity | partial | auth, runtime, delegation, audit | No laptop/stdio credential migration, downstream per-user identity or scale proof. | Connect a real client and provider; revoke the user and prove downstream writes stop. |
| MCP-002 | Excessive backend privilege | partial | action, runtime, github | Configured gateway permissions are not authoritative downstream user permissions. | Give a test user less privilege than the service account and prove forbidden provider writes fail. |
| MCP-003 | Enterprise buying / audit needs | partial | audit, tenant, strict_tenant | No cross-layer inventory, external immutable evidence or SOC 2 readiness assessment. | Verify tenant-scoped export, retention and tamper evidence with an external log destination. |
| MCP-004 | Proof of security / CI | partial | runtime, supply | No whole-system capability/call-graph reachability analysis. | Enumerate every credential/tool execution route and attempt approval bypass on each. |
| MCP-005 | Auth interoperability / safe tool design | partial | mcp, schema, input | OAuth discovery, stdio and real client schema compatibility remain unverified. | Run discovery, reconnect and invalid arguments through a named real client matrix. |
| MCP-006 | OAuth UX / discovery | missing | None | No end-to-end OAuth discovery/consent onboarding implementation demonstrated in reviewed core. | Implement metadata and consent flow; test supported clients and negative redirects. |
| MCP-007 | OAuth tokens / client quirks | partial | auth, oauth | OAuth helper is standalone; DCR/CIMD, router and service-worker interoperability are absent. | Exercise token audience, metadata and callback routing in real clients. |
| MCP-008 | Delegated identities | partial | delegation, runtime | No cross-provider token exchange, credential broker or consent federation. | Validate two-hop delegation and ancestor revocation against real downstream authorization. |
| MCP-009 | SSRF and tool-output injection | partial | network, taint | GitHub transport checks do not secure arbitrary URL/PDF servers or all hostile document content. | Use an isolated fetch/PDF adapter with metadata traps and hostile returned documents. |
| MCP-010 | SSRF / DNS rebinding | partial overall; gateway boundary verified | network, Phase 9 evidence | Real system-resolver/TCP/TLS IPv4, IPv6, dual-stack and rebinding checks pass for EvilGum's Python transport. External MCP/Node implementations and customer network topology remain outside this verification. | Review the customer host allowlist and deployment egress policy; run its real workflow. See PHASE09_DNS_REBINDING_VERIFICATION.md. |
| MCP-011 | Agent credential bootstrap / human consent | missing | None | No claim-token bootstrap or independent human ownership proof workflow. | Design separate human approval identity and test attempted agent self-claim. |
| MCP-012 | Prompt-injection detection quality | partial; Phase 10 quality gate failed | waf, taint, frozen evaluation | Accuracy is now measured: prompt signatures detected 0/60 labeled attacks and flagged 0/56 benign examples in the external test split. Tested authorization/taint controls still work, but the 80% detection target fails. | Evaluate a context-aware candidate on a fresh disjoint benchmark, including legitimate task contexts. See PHASE10_DETECTION_VERIFICATION.md. |
| MCP-013 | Pre-execution safety / bypass | partial; Phase 11 local verification passed, staging pending | runtime, taint, waf, asymmetric mediation | The supported adapter now rejects missing, altered, expired and replayed gateway proofs before effects. Direct credentials, host egress and alternate execution paths remain outside this guarantee. | Retrieve staging regression and execute real-HTTPS mediation checks. See PHASE11_MEDIATION_VERIFICATION.md. |
| MCP-014 | MCP proxy feasibility | partial; Phase 12 locally verified | mcp, taint, durable output provenance | Supported HTTP tool responses now cause durable tenant/session sink denial, including across delegated agents; forged trust labels cannot clear it. Cross-session/external context and stdio remain outside the guarantee. | Staging and real-agent acceptance; evaluate conservative false positives. See PHASE12_13_VERIFICATION.md. |
| MCP-015 | Buyer behavior / guardrail tradeoffs | partial; Phase 13 locally verified | modes, signed mode policy | Signed restart transitions, configuration binding, rollback prevention and audit failure paths are tested. Production stays enforce-only; customer rollout acceptance remains unmeasured. | Staging verification, then an isolated customer shadow pilot with measured latency/false positives. See PHASE12_13_VERIFICATION.md. |
| MCP-016 | Desktop control / local files | missing | None | No desktop/browser/mobile OS sandbox, symlink/TOCTOU enforcement or mutation rollback. | Define a separate device execution adapter and OS boundary before claiming coverage. |
| MCP-017 | Threat modeling | partial | auth, runtime, taint, threat_model | Eight reviewed local risk groups now have executed regression evidence; original article claims, all external threat boundaries and staging are not verified. | Run the same eight-risk gate on dedicated staging, then independent/customer abuse-path review. |
| MCP-018 | Vendor activity / competitive landscape | research_only | None | Vendor marketing and latency claims are competitive research, not one reproduced product defect. | Define a fair workload and independently benchmark products; exclude this record from solved-bug claims. |
| CC-020 | Session transcript and connector inventory visibility | partial | audit, privacy, inventory | Observed gateway metadata inventory is locally verified; full transcript storage, unobserved connectors, automated retention/deletion and staging remain outside acceptance. | Verify tenant-scoped inventory in dedicated staging and define retention, archival and real workload acceptance. |
| LC-003 | Agent platform surface / self-hosting lifecycle | missing | None | No LangGraph platform integration or complete capability reachability inventory. | Inventory run APIs, SQL, REST and nested agent paths; enforce and verify each execution boundary. |
| LC-004 | Separation of orchestration and execution / task controls | partial | action, delegation, runtime | Role/action scopes are enforced only when the orchestrator routes calls through the gateway. | Run plan/code/test/review identities and attempt cross-role and direct-path execution. |
| LC-009 | Guardrail placement / PII and HITL | partial | runtime, privacy, taint | No real search/email/user-deletion/payment workflow or full before/after agent integration. | Test an approved and denied destructive action plus sensitive response through a real workflow. |
| LC-014 | Callback placement / pre-execution enforcement | partial | runtime, coverage | Gateway dispatch is enforced but skipped callbacks and direct/nested tool paths remain outside it. | Attempt async and nested bypasses and verify provider-side zero effects. |
| SYS-010 | Workflow-aware MCP authorization | partial | action, runtime | Static action/resource rules do not model all ERP business states or native permission drift. | Bind a real business-state precondition and prove a state change invalidates approval before write. |
| SYS-011 | Shadow workflow inventory and lifecycle | missing | None | No organization-wide shadow-workflow discovery or lifecycle inventory collector. | Reconcile sanctioned inventory against independently observed connector and provider activity. |
| GOV-010 | Agent approval friction / uptime | partial | admin, recovery | No approval-fatigue study, distributed failover or measured availability target. | Run approval UX pilot and gateway/store outage drills under sustained load. |
| GOV-013 | Runtime policy system validation | partial | runtime, audit | Enforced decisions exist; integration bypass, credential isolation and external audit assurance remain. | Run real-provider allow/deny/bypass cases and independently verify exported audit evidence. |
| NSEC-001 | MCP authentication / CI/CD automation | partial | auth, action | Gateway JWT checks do not patch or prevent direct access to a vulnerable CircleCI server. | Use a disposable CI adapter; spoof Host/Origin without auth and confirm zero pipeline effects. |
| NSEC-002 | CI/CD delegated permissions | partial | action, delegation | No CI adapter evaluates the actual caller's native pipeline privileges. | Compare real caller and shared-token rights and reject unauthorized pipeline triggers. |
| NSEC-005 | Coding-agent repository trust / RCE | partial | supply | Project scanner is standalone and cannot stop Claude Code from loading attacker repository configuration. | Integrate a mandatory trusted-config launch gate and test a malicious disposable checkout. |
| NSEC-006 | Coding agent persistence of trust | partial | supply, delegation | Gateway trust controls do not invalidate coding-agent cached workspace trust or inherited CI configuration. | Restart a headless agent/subagent after config drift and prove executable configuration is rejected. |
| RTS-004 | Human-in-the-loop agent pentesting / engagement scoping | partial | action, runtime, delegation | No pentest engagement adapter or authoritative engagement scope lifecycle. | Test scope expiry/change across a multi-step synthetic engagement and deny stale approvals. |
| BTS-001 | Agent identity / incident response | partial | admin, delegation, runtime | Gateway revocation does not revoke every existing cloud/OAuth/CI credential or prevent external minting. | Revoke a test agent while it holds multiple provider grants and measure last possible action. |
| BB-001 | AI application bug bounty / prompt injection / MCP | research_only | None | Unspecified bounty findings have no target or reproducible security property to verify. | Obtain a sanitized reproduction and impact criterion before claiming a fix. |
| ASK-006 | Independent post-action verification / multi-hop tools | partial | receipt, github, oracle | A separate local destination database is independently checked; actual external-provider state remains unverified. | Read actual provider state independently after allowed, denied and timed-out writes. |
| ASK-010 | AI security test coverage / evaluation | partial | runtime, taint, receipt | Internal regressions do not constitute a general AI/RAG/memory multi-step pentest product. | Define and execute a representative multi-step evaluation suite with downstream effect oracles. |
| ASK-012 | Shadow agents / post-grant behavior / inventory | partial | coverage | Ledger can classify supplied observations but cannot discover unregistered agents or missing events. | Compare independent provider events with gateway observations and expose unobserved paths. |
| ASK-019 | Gateway bypass / security integration friction | partial | coverage, github | One adapter rejects unsigned calls; other direct credentials and network routes remain usable. | Test credential removal and provider/network restrictions with an attempted direct bypass. |
| ASK-020 | Containment timing / approval tradeoffs | partial | runtime, admin | Pre-dispatch denial is tested; external side effects and fleet-wide containment timing are not. | Measure revocation-to-last-action under concurrent calls and in-flight provider execution. |
| INS-001 | MCP OAuth trust / redirect handling | partial | oauth | Exact redirect helper is not integrated into a real OAuth client; SDK issue not independently reproduced. | Reproduce controlled malicious-server redirect against the selected SDK and integrate the fix. |
| N8N-007 | Approval enforcement point / workflow versus agent execution graphs | partial | runtime, coverage | Gateway approval checks do not force n8n internal/direct tool calls through the protected route. | Exercise both workflow-node and internal-agent execution paths against one effect-recording provider. |
| N8N-020 | MCP client compatibility / schema enforcement boundary | partial | input | Constraints are enforced without flattening and unsupported schemas rejected; real Gemini/n8n compatibility remains unverified. | Test const and unsupported schemas; preserve validation or explicitly reject conversion. |
| SELFHOSTED-010 | MCP mobile-device execution authorization | missing | None | No mobile-device relay adapter, device-scoped session checks or screenshot secret filtering. | Implement device identity/action checks and test cross-device calls plus screenshot data leakage. |
| SELFHOSTED-011 | Selfhosted AI/MCP deployment hardening | partial | boot | Core startup checks do not verify another relay's Compose defaults or session-secret rotation. | Audit actual deployment defaults and prove rotation invalidates existing sessions. |
| KUBERNETES-002 | In-house AI SRE framework | missing | None | No functional multi-cluster SRE adapter or thousands-of-clusters fleet evidence; AdapterSpec is only a helper. | Implement isolated cluster adapters and shared-state enforcement before scaling tests. |
| KUBERNETES-004 | Flux operator MCP | missing | None | Signed gateway policies do not validate Helm chart versus app version or Flux image provenance. | Validate release metadata and image digest at an isolated deployment approval boundary. |
| KUBERNETES-005 | MCP-based AI SRE | partial | taint, privacy | No real Kubernetes secret/log adapter or control over downstream model logs and memory. | Use canary secrets in an isolated cluster and trace every model, memory and tool destination. |
| DEVOPS-011 | Uncontrolled MCP observability queries reportedly create telemetry problems | partial | rate, tenant, action | Request limits do not bound telemetry query complexity, backend cost or native cross-tenant log permissions. | Run broad/expensive queries against isolated telemetry and assert tenant scope plus resource budgets. |

## Evidence index

Tests may support multiple records. Do not add their counts to infer distinct solved problems. Every listed test reference was matched to a passing case in the fresh local run.

### auth

Gateway JWT audience, issuer and expiry rejection.

**Limit:** Gateway tests with synthetic identities; not downstream OAuth consent or IdP federation.

Implementation: [interceptor/auth.py](../interceptor/auth.py).

- [tests/test_v6_hardening.py::test_ag01_wrong_audience_rejected](../tests/test_v6_hardening.py): 1 passing parameter cases.
- [tests/test_v6_enterprise.py::test_auth08_wrong_issuer_rejected](../tests/test_v6_enterprise.py): 1 passing parameter cases.
- [tests/test_v6_enterprise.py::test_auth06_expired_rejected](../tests/test_v6_enterprise.py): 1 passing parameter cases.

### action

Exact configured tenant/agent/action/resource decisions.

**Limit:** Synthetic policy/effect tests; policy is not a live downstream permission lookup.

Implementation: [interceptor/action_policy.py](../interceptor/action_policy.py).

- [tests/test_action_policy.py::test_exact_grant_allows_legitimate_side_effect](../tests/test_action_policy.py): 1 passing parameter cases.
- [tests/test_action_policy.py::test_ungranted_coordinates_block_before_side_effect](../tests/test_action_policy.py): 5 passing parameter cases.
- [tests/test_action_policy.py::test_explicit_deny_wins](../tests/test_action_policy.py): 1 passing parameter cases.

### runtime

Approvals and delegation checked before gateway forwarding; replay/revocation denied.

**Limit:** Mock provider plus official SDK loopback; enforced only on routed supported traffic.

Implementation: [interceptor/runtime_security.py](../interceptor/runtime_security.py).

- [tests/test_runtime_security.py::test_gateway_dispatch_boundary](../tests/test_runtime_security.py): 14 passing parameter cases.
- [tests/test_runtime_security.py::test_official_mcp_sdk_approval_through_real_loopback](../tests/test_runtime_security.py): 1 passing parameter cases.

### admin

Tenant-scoped authenticated operator approval and containment APIs.

**Limit:** Synthetic admin JWTs; no human identity enrollment or real operator acceptance.

Implementation: [interceptor/runtime_admin.py](../interceptor/runtime_admin.py).

- [tests/test_runtime_admin.py::test_operator_approval_boundary](../tests/test_runtime_admin.py): 9 passing parameter cases.
- [tests/test_runtime_admin.py::test_containment_and_revoke_are_tenant_scoped](../tests/test_runtime_admin.py): 1 passing parameter cases.

### delegation

Attenuation and persisted ancestor revocation.

**Limit:** Gateway-specific tokens; not OAuth token exchange or downstream grant revocation.

Implementation: [interceptor/delegation.py](../interceptor/delegation.py).

- [tests/test_phase4_delegation.py::test_valid_attenuation_and_chain](../tests/test_phase4_delegation.py): 1 passing parameter cases.
- [tests/test_phase4_delegation.py::test_privilege_expansion_rejected](../tests/test_phase4_delegation.py): 1 passing parameter cases.
- [tests/test_runtime_security.py::test_delegation_restart_preserves_ancestor_revocation](../tests/test_runtime_security.py): 1 passing parameter cases.

### audit

Tamper-evident decision records and fail-closed required audit.

**Limit:** Local file chain; not immutable external storage or compliance certification.

Implementation: [interceptor/audit.py](../interceptor/audit.py).

- [tests/test_v6_audit.py::test_audit_tamper_detected](../tests/test_v6_audit.py): 1 passing parameter cases.
- [tests/test_v6_audit.py::test_proxy_logs_denials_and_allows](../tests/test_v6_audit.py): 1 passing parameter cases.
- [tests/test_phase1_reliability.py::test_audit_failure_prevents_forwarding](../tests/test_phase1_reliability.py): 1 passing parameter cases.

### mcp

Supported HTTP MCP SDK discovery/calls and explicit unsupported-request rejection.

**Limit:** One SDK loopback path; not full desktop/client/stdio compatibility.

Implementation: [interceptor/proxy.py](../interceptor/proxy.py).

- [tests/test_mcp_transport.py::test_official_sdk_discovery_calls_denials_and_reconnect](../tests/test_mcp_transport.py): 1 passing parameter cases.
- [tests/test_mcp_boundary.py::test_unsupported_requests_never_forward](../tests/test_mcp_boundary.py): 19 passing parameter cases.

### input

Reviewed input constraints enforced before provider effects.

**Limit:** Bounded offline schema subset; unsupported keywords rejected; real n8n/Gemini acceptance pending.

Implementation: [interceptor/input_schema.py](../interceptor/input_schema.py).

- [tests/test_input_schema_boundary.py::test_constraints_enforced_before_provider_effect](../tests/test_input_schema_boundary.py): 7 passing parameter cases.
- [tests/test_input_schema_boundary.py::test_unsupported_constraints_are_rejected_not_removed](../tests/test_input_schema_boundary.py): 7 passing parameter cases.

### oracle

Separate-process destination database independently confirms effects and timeout uncertainty.

**Limit:** Disposable local provider, not live GitHub/native business authorization.

Implementation: [interceptor/runtime_security.py](../interceptor/runtime_security.py).

- [tests/test_independent_effect_oracle.py::test_independent_destination_state](../tests/test_independent_effect_oracle.py): 3 passing parameter cases.

### strict_tenant

Strict tenant identity and equal-agent cross-tenant denial.

**Limit:** Production loader defaults strict; legacy embedded configuration may opt out.

Implementation: [interceptor/auth.py](../interceptor/auth.py).

- [tests/test_tenant_identity_boundary.py::test_missing_malformed_or_conflicting_tenant_cannot_dispatch](../tests/test_tenant_identity_boundary.py): 8 passing parameter cases.
- [tests/test_tenant_identity_boundary.py::test_equal_agent_names_do_not_grant_cross_tenant_access](../tests/test_tenant_identity_boundary.py): 2 passing parameter cases.

### schema

Schema/description pin drift quarantine.

**Limit:** Argument checks now enforce a bounded schema subset; no equivalence-preserving schema conversion.

Implementation: [interceptor/schema_lock.py](../interceptor/schema_lock.py).

- [tests/test_beta_gates.py::test_pin_requires_observation_and_drift_stays_quarantined](../tests/test_beta_gates.py): 1 passing parameter cases.
- [tests/test_v6_enterprise.py::test_sch04_description_poisoning_blocked](../tests/test_v6_enterprise.py): 1 passing parameter cases.

### network

Allowlisted public HTTPS destination checks and pinned connection implementation.

**Limit:** Resolver/socket/TLS are mocked in these regressions; no hostile real DNS/TLS or dual-stack exercise.

Implementation: [interceptor/pinned_https.py](../interceptor/pinned_https.py).

- [tests/test_signed_policy_and_transport.py::test_transport_connects_numeric_ip_but_preserves_tls_hostname](../tests/test_signed_policy_and_transport.py): 1 passing parameter cases.
- [tests/test_signed_policy_and_transport.py::test_dns_rebinding_denied_before_tls_or_http](../tests/test_signed_policy_and_transport.py): 1 passing parameter cases.
- [tests/test_phase8_adapters.py::test_private_and_metadata_addresses_fail](../tests/test_phase8_adapters.py): 5 passing parameter cases.

### taint

Configured source-to-sink blocking and tested encoded/chunked fingerprints.

**Limit:** No arbitrary transformation proof, whole-agent memory tracking or uncontrolled egress containment.

Implementation: [interceptor/taint.py](../interceptor/taint.py).

- [tests/test_v6_hardening.py::test_ag05_fetch_url_is_egress_sink_blocked_after_taint](../tests/test_v6_hardening.py): 1 passing parameter cases.
- [tests/test_v6_remaining.py::test_r9_coarse_mode_still_default_blocks](../tests/test_v6_remaining.py): 1 passing parameter cases.
- [tests/test_review_regressions.py::test_review_taint_bypasses](../tests/test_review_regressions.py): 3 passing parameter cases.

### waf

Selected attack-signature rejection and benign controls.

**Limit:** Not a representative prompt-injection precision/recall benchmark.

Implementation: [mesh/semantic_waf.py](../mesh/semantic_waf.py).

- [tests/test_v6_enterprise.py::test_waf03_each_signature_blocked](../tests/test_v6_enterprise.py): 5 passing parameter cases.
- [tests/test_v6_enterprise.py::test_waf05_benign_base64_not_blocked_or_mangled](../tests/test_v6_enterprise.py): 1 passing parameter cases.

### modes

Shadow observation versus enforce blocking behavior.

**Limit:** Legacy/general gateway controls; guarded runtime requires enforce mode; no customer rollout study.

Implementation: [interceptor/proxy.py](../interceptor/proxy.py).

- [tests/test_v6_observability.py::test_shadow02_would_block_recorded](../tests/test_v6_observability.py): 1 passing parameter cases.
- [tests/test_v6_observability.py::test_shadow05_enforce_still_blocks](../tests/test_v6_observability.py): 1 passing parameter cases.

### privacy

Selected response PII and error-channel handling.

**Limit:** Synthetic detector; not log-store privacy, retention or multimodal DLP assurance.

Implementation: [interceptor/proxy.py](../interceptor/proxy.py).

- [tests/test_v6_hardening.py::test_ag09_response_pii_redacted](../tests/test_v6_hardening.py): 1 passing parameter cases.
- [tests/test_v6_enterprise.py::test_dlp08_error_channel_stripped](../tests/test_v6_enterprise.py): 1 passing parameter cases.

### receipt

Pinned signed receipts bound to exact intent; uncertain outcomes preserved.

**Limit:** Trusted signer statement, not independently observed authoritative destination state.

Implementation: [interceptor/provider_receipts.py](../interceptor/provider_receipts.py).

- [tests/test_provider_receipts.py::test_receipts_through_gateway](../tests/test_provider_receipts.py): 15 passing parameter cases.
- [tests/test_provider_receipts.py::test_event_id_cannot_be_reused_for_another_intent](../tests/test_provider_receipts.py): 1 passing parameter cases.

### coverage

Attribution/replay checks for supplied provider observations.

**Limit:** Standalone observation ledger; no inventory crawler or comprehensive provider event collector.

Implementation: [interceptor/coverage.py](../interceptor/coverage.py).

- [tests/test_phase2_coverage.py::test_direct_provider_call_is_reported_as_bypass](../tests/test_phase2_coverage.py): 1 passing parameter cases.
- [tests/test_review_regressions.py::test_coverage_durable_replay_and_event_idempotency](../tests/test_review_regressions.py): 1 passing parameter cases.

### supply

Standalone config scan and integrated signed gateway-policy loading.

**Limit:** Scanner is not a mandatory coding-agent launch hook; policy signature does not attest remote executable bytes.

Implementation: [interceptor/supply_chain.py](../interceptor/supply_chain.py).

- [tests/test_phase7_supply_chain.py::test_project_config_scanner_flags_execution_but_allows_data](../tests/test_phase7_supply_chain.py): 1 passing parameter cases.
- [tests/test_signed_policy_and_transport.py::test_signed_policy_actual_bytes_rollback_and_tamper](../tests/test_signed_policy_and_transport.py): 1 passing parameter cases.

### oauth

Standalone exact redirect/resource allowlist helper.

**Limit:** Not wired into an OAuth client flow; does not fix an upstream SDK vulnerability.

Implementation: [interceptor/adapter_security.py](../interceptor/adapter_security.py).

- [tests/test_phase8_adapters.py::test_oauth_exact_redirect_and_resource_boundary](../tests/test_phase8_adapters.py): 1 passing parameter cases.

### recovery

Single-worker guard, atomic approval consumption and SQLite recovery.

**Limit:** Local processes/storage, not distributed worker/node availability.

Implementation: [interceptor/durable_state.py](../interceptor/durable_state.py).

- [tests/test_phase1_reliability.py::test_second_worker_is_rejected](../tests/test_phase1_reliability.py): 1 passing parameter cases.
- [tests/test_process_recovery.py::test_one_approval_across_independent_processes](../tests/test_process_recovery.py): 1 passing parameter cases.
- [tests/test_process_recovery.py::test_consistent_backup_restore_preserves_security_decisions](../tests/test_process_recovery.py): 1 passing parameter cases.

### rate

Per-tenant request budget enforcement.

**Limit:** Fakeredis and synthetic requests; not query cost, telemetry budgets or cluster capacity.

Implementation: [interceptor/rate_limiter.py](../interceptor/rate_limiter.py).

- [tests/test_v6_enterprise.py::test_dos03_rate_limit_exhaustion](../tests/test_v6_enterprise.py): 1 passing parameter cases.
- [tests/test_v6_tenancy.py::test_iso02_rate_limit_is_per_tenant](../tests/test_v6_tenancy.py): 1 passing parameter cases.

### tenant

Tested tenant isolation for admin and taint state.

**Limit:** Not a complete penetration test of every hosted product path.

Implementation: [interceptor/admin.py](../interceptor/admin.py).

- [tests/test_beta_gates.py::test_real_admin_routes_cannot_read_or_mutate_other_tenant](../tests/test_beta_gates.py): 1 passing parameter cases.
- [tests/test_v6_tenancy.py::test_iso01_taint_does_not_bleed_across_tenants](../tests/test_v6_tenancy.py): 1 passing parameter cases.

### boot

Selected unsafe production settings rejected.

**Limit:** Not an audit of every deployment, relay, secret rotation or client session.

Implementation: [interceptor/config.py](../interceptor/config.py).

- [tests/test_v6_enterprise.py::test_boot01_verify_false_in_prod_refused](../tests/test_v6_enterprise.py): 1 passing parameter cases.
- [tests/test_v6_hardening.py::test_ag01_boot_refuses_placeholder_secret](../tests/test_v6_hardening.py): 1 passing parameter cases.

### github

Exact allowlisted GitHub issue write through adapter; replay/direct unsigned call denied.

**Limit:** Fake GitHub responses; no real repository acceptance yet.

Implementation: [interceptor/github_adapter.py](../interceptor/github_adapter.py).

- [tests/test_github_adapter.py::test_gateway_to_adapter_to_provider_and_signed_receipt](../tests/test_github_adapter.py): 1 passing parameter cases.
- [tests/test_github_adapter.py::test_repositories_and_arguments_fail_before_http](../tests/test_github_adapter.py): 4 passing parameter cases.

## Next gates

1. Real disposable GitHub workflow and independent effect checks: strengthen MCP-002, ASK-006 and ASK-019. Requires the deferred restricted token/repository and a named client.
2. Tenant isolation review across all operator/gateway/adapter paths: synthetic tests exist, but complete hosted-system acceptance is pending.
3. Real DNS/TLS adversary, dependency outage, revocation race and restore drills in isolated staging.
4. Real backing services, shared-state implementation, sustained load and multi-node recovery before claiming fleet readiness.
5. Implement missing adapters/collectors and mandatory host boundaries; tests alone cannot close those gaps.
6. Independent security review and customer acceptance. No enterprise certification or production-completion claim is made.


Phase 10 learned-candidate follow-up (2026-10-22): 104/142 attacks detected, 10/40 benign false positives, staging p95 422 ms. This offline candidate failed quality acceptance and was not integrated. All 564 local/staging regressions and 19 network/storage checks passed. See PHASE10_LEARNED_VERIFICATION.md; the original failed Phase 10 evidence is preserved.


Phase 10 compact candidate: rejected on disclosed development data. Staging detected 83/142 attacks with 5/40 false positives and p95 79.86 ms; four predictions differed across Windows/Linux with identical tokens and model files. All 589 local/staging regressions passed. See PHASE10_COMPACT_VERIFICATION.md and PHASE10_CONTEXT_DEVELOPMENT_PLAN.md. No gateway or production deployment.

Phase 10 context candidate (2026-10-28): rejected on disclosed development
data. It detected 46/142 attacks, produced 0/40 benign false positives, inspected
all cases and measured 276.72 ms p95 locally. A full development threshold sweep
found no threshold satisfying both the unchanged 80% recall and 5% false-positive
gates. Forty-nine contracts and 640 local regressions passed; an earlier isolated
staging context bundle passed 617 regressions. The model was not uploaded or
integrated, no fresh holdout was consumed, and Phase 11 remains unstarted. See
PHASE10_CONTEXT_VERIFICATION.md and PHASE10_CONTEXT_EVIDENCE.json.

## Phases 14–15 supplemental evidence

- **threat_model:** `interceptor/threat_model.py`, `tests/fixtures/phase14_threat_model.json`, `scripts/verify_threat_model.py`; 13 gate/compound checks and 39 selected risk scenarios passed locally.
- **inventory:** `interceptor/inventory.py`, gateway/factory/admin/UI integration and `tests/test_phase15_inventory.py`; 48 focused checks passed locally, including official MCP SDK real loopback HTTP.
- Exact source hashes, full test reports and UI evidence: `PHASE14_15_EVIDENCE.json`. Staging, full external coverage and production rollout are not claimed.
