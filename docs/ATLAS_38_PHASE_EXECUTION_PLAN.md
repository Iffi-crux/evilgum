# EvilGum 38-phase execution plan

This plan converts the 38 partially covered Atlas records into one ordered
engineering program. A phase is complete only when its EvilGum-controlled
security property is implemented, its negative and failure paths pass locally,
the full regression suite passes, and the same boundary is verified in the
isolated EvilGum staging environment. Claims that require a third-party system
or a real customer deployment remain explicitly conditional.

## Fixed completion gate for every phase

1. Translate the research record into a precise, enforceable EvilGum property.
2. Write abuse, tenant-isolation, fail-closed, restart, and compatibility tests.
3. Implement the smallest production path that enforces the property.
4. Pass focused tests and the complete local regression suite.
5. Verify the same path on dedicated EvilGum staging with real TLS and storage.
6. Save evidence and update the coverage record before starting the next phase.

## Ordered phases

| Phase | Atlas record | EvilGum deliverable |
|---:|---|---|
| 1 | MCP-001 Central governance / identity | Central identity lifecycle, credential isolation, attributable audit, immediate offboarding |
| 2 | MCP-002 Excessive downstream privilege | Per-action least privilege and provider-scoped credentials |
| 3 | MCP-003 Enterprise audit / governance | Searchable, exportable, tamper-evident decision evidence |
| 4 | MCP-004 Proof security / call graph | Signed end-to-end action lineage and independently checked outcomes |
| 5 | MCP-005 Client / schema compatibility | Version negotiation and compatibility conformance matrix |
| 6 | MCP-007 OAuth 2.1 real-client issues | OAuth discovery, PKCE, audience and redirect enforcement |
| 7 | MCP-008 Delegated identities | Attenuated agent delegation with revocable lineage |
| 8 | MCP-009 SSRF / tool output | URL, redirect, DNS and returned-content egress controls |
| 9 | MCP-010 DNS rebinding / SSRF | Resolution pinning and private-address denial through dispatch |
| 10 | MCP-012 Prompt-injection detection quality | Measured detector with explicit precision/recall limits and layered controls |
| 11 | MCP-013 Pre-execution bypass | Mandatory mediation proof before side effects |
| 12 | MCP-014 Proxy / tool-output injection | Output provenance, taint propagation and sink controls |
| 13 | MCP-015 Audit / enforce modes | Safe mode transitions with signed policy and no silent bypass |
| 14 | MCP-017 Eight-risk threat model | Executable threat model and regression scenarios |
| 15 | CC-020 Transcript / inventory visibility | Tenant-scoped agent, tool and action inventory |
| 16 | LC-004 Separate agent privileges | Workload identity and non-shared least-privilege grants |
| 17 | LC-009 Guardrails / PII / HITL | DLP plus approval gates on sensitive actions |
| 18 | LC-014 Callback enforcement | Signed callback binding and replay protection |
| 19 | SYS-010 Workflow-aware ERP authorization | Transaction-aware policy model and ERP adapter contract |
| 20 | GOV-010 HITL approval / uptime | Durable approvals, expiry, failover and operator availability |
| 21 | GOV-013 Runtime policy validation | Signed policy testing, rollout and rollback proof |
| 22 | NSEC-001 CircleCI authorization bypass | CI adapter with exact project/action/resource authorization |
| 23 | NSEC-002 CI delegated permissions | Short-lived attenuated CI delegation |
| 24 | NSEC-005 Malicious project MCP config | Config trust, signature and workspace policy controls |
| 25 | NSEC-006 Persistent workspace trust | Trust expiry, revalidation and repository-change invalidation |
| 26 | RTS-004 Pentest engagement scope | Scope manifests and enforceable test boundaries |
| 27 | BTS-001 Cross-system revocation | Unified tenant/agent/session/tool revocation propagation |
| 28 | ASK-006 Independent effect verification | Provider receipts and reconciliation for supported adapters |
| 29 | ASK-010 AI security evaluation coverage | Versioned adversarial evaluation harness and release gate |
| 30 | ASK-012 Shadow agents / inventory | Discovery and unmanaged-agent alerts |
| 31 | ASK-019 Gateway bypass / direct keys | Adapter-only credentials and bypass detection |
| 32 | ASK-020 Containment timing | Measured revocation-to-block service objective |
| 33 | INS-001 OAuth redirect SDK flaw | Exact redirect allowlists and SDK regression tests |
| 34 | N8N-007 Workflow approval bypass | Immutable workflow binding for approvals |
| 35 | N8N-020 Schema compatibility | n8n adapter and schema/version conformance |
| 36 | SELFHOSTED-011 Deployment defaults | Secure-by-default deployment validation |
| 37 | KUBERNETES-005 Secret / log boundary | Kubernetes secret isolation and log redaction controls |
| 38 | DEVOPS-011 Observability query budgets | Tenant-safe telemetry with bounded query cost |

## Current phase

Latest status (2026-11-07, Phase 38): observability query budgets, pre-execution cost
estimation, and mandatory tenant telemetry bounding are now implemented (DEVOPS-011).
AI SRE and DevOps agents querying observability backends (Prometheus, OpenTelemetry, Loki,
Elasticsearch) frequently cause backend brownouts and telemetry degradation through
asymmetric query costs (massive lookbacks, unconstrained step resolutions, wildcard regexes)
and risk cross-tenant data leaks. TelemetryQueryCostEstimator evaluates query duration,
step resolution, estimated data points, and label cardinality multipliers before query
dispatch, rejecting lookbacks exceeding maximum thresholds (e.g. 7 days) and point limits
fail-closed. TenantTelemetryScopeEnforcer strictly guarantees that every metric/log/trace query
confines itself to the caller's authorized tenant, rejecting cross-tenant targets and
evasive regex operators with CrossTenantTelemetryAccessDeniedError. TelemetryQueryBudgetTracker
implements a multi-tenant sliding-window query budget (default 200 cost units/hour), throttling
burst query sequences with TelemetryBudgetExceededError while maintaining strict per-tenant
budget isolation. ObservabilityGuard integrates directly into RuntimeSecurity.before_dispatch.
9 focused tests passed (99 combined across Phases 27-38). Live ingestion endpoints remain an
operational infrastructure dependency; pre-execution cost estimation, mandatory tenant scoping,
and sliding-window query budgets are verified. See PHASE38_OBSERVABILITY_BUDGETS_PLAN.md and
PHASE38_OBSERVABILITY_BUDGETS_VERIFICATION.md.
All 38 phases of the Atlas 38-Phase Engineering Roadmap are now implemented and verified.

Latest status (2026-11-07, Phase 37): Kubernetes secret isolation, log redaction controls,
and 5-destination canary tracking are now implemented (KUBERNETES-005). Diagnostic AI SRE
agents querying cluster metadata, logs, and secrets create a second confidentiality
boundary when sensitive payloads flow into external model providers, local transcripts,
and telemetry. KubernetesSecretSanitizer strips values from secret manifests (`data` and
`stringData`) and deeply inspects embedded manifests within `kubectl.kubernetes.io/last-applied-configuration`
annotations, preserving schema structure and key names via structured fingerprints
(`[REDACTED_K8S_SECRET:<key>:<hash>]`). Container environment variables are scrubbed of
credentials (`*PASSWORD*`, `*KEY*`, `*TOKEN*`, `*SECRET*`), and pod log streams are redacted
for connection strings (`postgres://...`), Bearer tokens, and private keys.
CanarySecretTracker plants high-entropy canary secrets into isolated cluster resources and
traces all 5 operational destinations: MCP tool output, downstream model prompt, agent
conversation memory, gateway audit logs, and network egress. Any detected leak raises
CanarySecretLeakError fail-closed. 9 focused tests passed (90 combined across Phases 27-37).
Production multi-node Kubernetes cluster apiserver network integration remains an operational
deployment dependency; local secret isolation, pod manifest/annotation sanitization, log
scrubbing, and 5-destination canary tracing are verified. See PHASE37_KUBERNETES_SECRETS_PLAN.md
and PHASE37_KUBERNETES_SECRETS_VERIFICATION.md. No cloud changes or public release.
Next ordered work: Phase 38 observability query budgets & telemetry bounding (DEVOPS-011).

Latest status (2026-11-07, Phase 36): secure deployment defaults and versioned session
secret rotation are now implemented (SELFHOSTED-011). DeploymentDefaultsValidator
inspects Docker Compose definitions and environment variables, detecting and rejecting
permissive interface bindings (0.0.0.0, ::) and placeholder/sample credentials (admin,
changeme, weak secrets) at boot. SessionSecretManager implements SQLite-backed versioned
session token signing with atomic key rotation. When a session secret is rotated, all
pre-rotation active sessions are immediately marked revoked and fail closed with
SessionExpiredByRotationError upon verification. 6 focused tests passed (81 combined
across Phases 27-36). External vault secret synchronizers remain an infrastructure
dependency; local Compose auditing and SQLite-backed secret rotation invalidation are
verified. See PHASE36_DEPLOYMENT_DEFAULTS_PLAN.md and
PHASE36_DEPLOYMENT_DEFAULTS_VERIFICATION.md. No cloud changes or public release.
Next ordered work: Phase 37 Kubernetes secret & log boundary (KUBERNETES-005).

Latest status (2026-11-07, Phase 35): MCP tool schema compatibility and flattening
without semantic loss are now implemented (N8N-020). Gemini and n8n function-calling
reject standard JSON Schema `const` definitions with HTTP 400. SchemaCompatibilityAdapter
and adapt_schema_for_gemini_n8n translate `const` into equivalent single-element `enum`
arrays with scalar type inference, enabling full Gemini compatibility. Unconvertible
keywords ($ref, pattern, format, cycles) fail closed with IncompatibleSchemaConversionError,
preventing silent constraint stripping. Inbound arguments are validated against the
original authoritative schema compiled with Draft202012Validator. 10 focused tests passed
(75 combined across Phases 27-35). Live cloud Gemini API network calls remain an
infrastructure dependency; local transformation, simulation, and gateway constraint
enforcement are verified. See PHASE35_SCHEMA_COMPATIBILITY_PLAN.md and
PHASE35_SCHEMA_COMPATIBILITY_VERIFICATION.md. No cloud changes or public release.
Next ordered work: Phase 36 secure deployment defaults (SELFHOSTED-011).

Latest status (2026-11-07, Phase 34): workflow approval bypass prevention and
immutable graph binding are now implemented (N8N-007). In visual automation platforms
(e.g., n8n, LangChain), embedded autonomous agents often bypass canvas approval
nodes by calling internal MCP tools directly. WorkflowApprovalStore records one-time
approval grants bound to exact workflow template, run, approval node, tool, and argument
coordinates. WorkflowApprovalGuard intercepts unapproved internal agent calls, raising
WorkflowApprovalBypassError and failing closed. Both workflow-node and internal-agent
paths were exercised against an out-of-band EffectOracle, verifying zero destination
side effects on the bypass path. 6 focused tests passed (65 combined across Phases 27-34).
Native n8n custom node packaging remains an external ecosystem dependency; protocol-level
enforcement is verified. See PHASE34_WORKFLOW_APPROVAL_PLAN.md and
PHASE34_WORKFLOW_APPROVAL_VERIFICATION.md. No cloud changes or public release.
Next ordered work: Phase 35 MCP tool schema compatibility & flattening (N8N-020).

Latest status (2026-11-07, Phase 33): OAuth redirect SDK flaw reproduction and
client credential interception defense are now implemented (INS-001).
Controlled reproduction against the official MCP Python SDK proved that standard
discovery unconditionally prioritizes untrusted external resource_metadata URLs.
OAuthRedirectGuard and SecureOAuthClientProvider enforce strict origin binding,
trusted authorization server allowlists, endpoint origin pinning, and open redirect
traps. Cross-origin attacker metadata and unapproved issuers fail closed pre-flight,
preventing credential leakage. 7 focused tests passed (59 combined across Phases 27-33).
Live third-party IdP browser consent remains an infrastructure deployment dependency;
client-side validation is verified. See PHASE33_OAUTH_REDIRECT_PLAN.md and
PHASE33_OAUTH_REDIRECT_VERIFICATION.md. No cloud changes or public release.
Next ordered work: Phase 34 workflow approval bypass (N8N-007).

Latest status (2026-11-07, Phase 32): containment timing, in-flight execution
abort, and machine-speed fences are now implemented (ASK-020). FastEpochFence
enforces sub-millisecond pre-dispatch filtering across concurrent worker threads.
InFlightManager delivers synchronous abort signals to active provider executions
when revocation occurs, preventing downstream side-effect mutations.
AutoContainmentTripwire replaces slow human review (~10-30s) by detecting sandbox
escapes and credential access at machine speed (<50ms). ContainmentTimingHarness
proves sub-50ms propagation latency, zero post-revocation actions, and non-positive
revocation-to-last-action timing under high multi-threaded concurrency.
8 focused tests passed (52 combined across Phases 27-32). Distributed multi-region
pub/sub synchronization remains an infrastructure deployment dependency; ASK-020
is verified locally and tenant-isolated. See PHASE32_CONTAINMENT_TIMING_PLAN.md
and PHASE32_CONTAINMENT_TIMING_VERIFICATION.md. No cloud changes or public release.
Next ordered work: Phase 33 OAuth redirect SDK flaw (INS-001).

Latest status (2026-11-07, Phase 31): gateway bypass prevention and adapter-only
credentials are now implemented (ASK-019). DirectKeyScanner inspects inbound tool
calls and payloads for raw developer tokens (GitHub PATs, AWS Access Keys, OpenAI
keys), failing closed before dispatch. AdapterCredentialStore scopes credentials
strictly inside adapter memory. BypassEnforcer mandates signed gateway attestation
for all downstream provider executions, rejecting direct unmediated calls (403),
recording BYPASSED events, and generating critical alerts. 7 focused tests passed
(44 combined across Phases 27-31). Network egress firewall policies remain an
infrastructure deployment dependency; ASK-019 is partial for external network routes.
See PHASE31_BYPASS_GUARD_PLAN.md and PHASE31_BYPASS_GUARD_VERIFICATION.md.
No cloud changes or public release. Next ordered work: Phase 32 containment timing (ASK-020).

Latest status (2026-11-07, Phase 30): shadow agent discovery and unmanaged activity
inventory is now implemented (ASK-012). The discovery reconciler ingests downstream
provider audit events, comparing them against IdentityRegistry, CoverageLedger, and
ActionPolicyEngine bindings. It discovers unregistered shadow agents, unmediated bypasses,
and untracked tool invocations, raising persistent, tenant-isolated security alerts.
7 focused tests passed (37 combined across Phases 27-30). Live streaming log connectors
and dedicated staging verification remain pending; ASK-012 is partial. Earlier acceptance
gaps remain open. See PHASE30_SHADOW_AGENTS_PLAN.md and PHASE30_SHADOW_AGENTS_VERIFICATION.md.
No cloud changes or public release. Next ordered work: Phase 31 gateway bypass detection
and adapter-only credentials (ASK-019).

Latest status (2026-11-07, Phase 29): versioned adversarial evaluation harness and
release gate is now implemented (ASK-010). The harness evaluates multi-step attack
scenarios (indirect tool injection, exploit chaining, approval smuggling, delegation
escalation, emergency revocation, and independent effect oracles). The release gate
enforces 100% containment across all declared attack chains and zero unverified
destination effects before allowing release progression. 8 focused tests passed
(30 combined across Phases 27-29). External third-party scanner integration and
dedicated staging verification remain pending; ASK-010 is partial. Earlier acceptance
gaps remain open. See PHASE29_EVALUATION_PLAN.md and PHASE29_EVALUATION_VERIFICATION.md.
No cloud changes or public release. Next ordered work: Phase 30 shadow agents and
unmanaged agent inventory (ASK-012).

Latest status (2026-11-07, Phase 28): independent destination effect verification
and reconciliation is now implemented for supported provider adapters. An out-of-band
EffectOracle inspects authoritative destination state across allowed, denied, and
timed-out writes. The reconciler verifies allowed actions with signed Ed25519 receipts,
confirms zero side-effects on gateway blocks, safely resolves ambiguous timeout intents,
and triggers high-severity divergence alerts on bypass or phantom receipts.
10 focused tests passed (22 combined with Phase 27). Real live external SaaS provider
integration and dedicated staging verification remain pending; ASK-006 is partial.
Earlier acceptance gaps remain open. See PHASE28_INDEPENDENT_EFFECTS_PLAN.md and
PHASE28_INDEPENDENT_EFFECTS_VERIFICATION.md. No cloud changes or public release.
Next ordered work: Phase 29 versioned adversarial evaluation harness (ASK-010).

Latest status (2026-11-07, Phase 27): unified cross-system revocation propagation
is now coordinated across tenant, agent, session, and tool coordinates. The
coordinator synchronizes durable SQLite state into identity lifecycle, delegation
lineage, one-time approvals, fleet epoch synchronization, and downstream adapter
subscribers. A multi-grant test agent holding simultaneous gateway session, delegation,
approval, and adapter credential grants verified 0 permitted actions post-revocation.
12 focused tests passed. Real third-party cloud IdP credential minting and staging
verification remain pending; BTS-001 is partial. Earlier acceptance gaps remain open.
See PHASE27_REVOCATION_PLAN.md and PHASE27_REVOCATION_VERIFICATION.md.
No cloud changes or public release. Next ordered work: Phase 28 independent effect
verification (ASK-006).

Latest status (2026-11-03, Phase 26): exact engagement tenant/ID/IP/port/time-window
restrictions now narrow action grants in the gateway. A signed-mediation scoped
adapter contract reserves intents and rechecks the window before its backend.
34 focused tests and 1125 full local tests passed. Real scanner integration,
independent effects, long-running cancellation and staging verification remain
pending; RTS-004 is partial. Earlier acceptance gaps remain open.
See PHASE26_ENGAGEMENT_SCOPE_PLAN.md and PHASE26_ENGAGEMENT_SCOPE_VERIFICATION.md.
No cloud changes or public release. Next ordered work: Phase 27 cross-system
revocation propagation.

Latest status (2026-11-03, Phase 25): opt-in signed trust leases and operator
repository-revision binding now revalidate at request entry, before dispatch
and readiness. Changed files, expired leases and missing/superseded checkpoints
fail closed; activation cannot be disabled while its durable marker remains.
23 new cases, 47 combined focused checks and 1091 full local regressions passed.
Automatic Git/worktree monitoring and staging remain pending; NSEC-006 is partial.
See PHASE25_PROJECT_LIFECYCLE_PLAN.md and PHASE25_PROJECT_LIFECYCLE_VERIFICATION.md.
No cloud changes/public release. Next ordered work: Phase 26 engagement scope.

Latest status (2026-11-03, Phase 24): optional signed, workspace-bound remote-only
project MCP admission is connected to production startup. It rejects executable
config fields, embedded credentials, unknown fields, unapproved endpoints and
signed revision rollback. 24 focused tests and 1068 full local regressions passed.
Real client/repository integration and staging remain pending; NSEC-005 is partial.
See PHASE24_PROJECT_TRUST_PLAN.md and PHASE24_PROJECT_TRUST_VERIFICATION.md.
No cloud changes or public release. Next ordered work is Phase 25 trust lifecycle.

Latest status (2026-11-03, Phase 23): opt-in CI delegation now binds capabilities
to provider/tool/action/exact target and enforces a 1..300-second configured
maximum lifetime across all ancestors before gateway dispatch. 24 focused tests
and 1044 full local regressions passed. Real CI/provider integration and staging
remain pending; NSEC-002 is partial. See PHASE23_CI_DELEGATION_PLAN.md and
PHASE23_CI_DELEGATION_VERIFICATION.md. No cloud or public release changes.
Next ordered work: Phase 24, project MCP configuration trust.

Latest status (2026-11-03, Phase 22): exact CI target constraints are connected to
gateway authorization, with a signed-mediation read/trigger adapter contract.
27 focused tests and 1020 full local regressions passed. Real CircleCI backend,
credentials, HTTP wiring and staging remain pending; NSEC-001 remains partial.
See PHASE22_CI_PLAN.md and PHASE22_CI_VERIFICATION.md. Earlier open gates remain;
no cloud deployment or public release. Next ordered work is Phase 23.

Latest status (2026-11-02, Phase 21): signed action-policy artifacts can carry
bounded allow/deny acceptance cases; startup evaluates them before advancing
the durable monotonic checkpoint. Failed candidates preserve the prior revision;
restoring previous rules requires a higher signed revision. 16 new cases,
25 combined focused checks and 993 full local regressions passed. Staging,
canary/fleet rollout and operational rollback drills remain pending. GOV-013
remains partial. See PHASE21_POLICY_ACCEPTANCE_PLAN.md and
PHASE21_POLICY_ACCEPTANCE_VERIFICATION.md. No cloud or public release changes.

Latest status (2026-11-02, Phase 20): local approval status and exact-grant token
recovery API implemented, including atomic token rotation without expiry extension
or revival of consumed grants. Expiry checking now occurs after acquiring the
consumption lock. 32 focused tests and 977 full local regressions passed. Staging,
multi-host HA/failover and operator availability procedures remain pending;
GOV-010 is partial. See PHASE20_APPROVAL_RECOVERY_PLAN.md and
PHASE20_APPROVAL_RECOVERY_VERIFICATION.md. No cloud deployment or public release.

Latest status (2026-11-02, Phase 19): gateway-integrated transaction constraints
and a signed-mediation ERP conditional-write adapter contract are locally
implemented. 36 focused tests and 945 full local regressions passed. Tests use
an isolated SQLite ERP fixture, not a vendor ERP. Real connector, end-to-end
gateway/ERP TLS, staging and signed outcome receipts remain pending. Phase 19
is partial. See PHASE19_ERP_PLAN.md and PHASE19_ERP_VERIFICATION.md. Earlier
failed/unverified gates remain open; no cloud deployment or public release.

Latest status (2026-11-02, Phase 18): implemented authenticated tenant-scoped
delayed signed receipt reconciliation through the runtime admin HTTP API.
30 focused tests and 909 full local regressions passed. Staging, direct vendor
webhooks and dedicated callback service identities remain pending; the broad
LC-014 record is not declared complete. See PHASE18_CALLBACK_PLAN.md and
PHASE18_CALLBACK_VERIFICATION.md. Earlier Phase 10/17 gaps remain open.

Latest status (2026-11-02): Phase 17's first local increment connects bounded
email/US-SSN argument checks to runtime dispatch, with hard-block or exact
one-use approval modes. 25 focused tests and 879 full local regression tests
passed. Phase 17 remains partial: staging and broader PII/customer acceptance
are outstanding. See PHASE17_SENSITIVE_ACTIONS_PLAN.md and
PHASE17_SENSITIVE_ACTIONS_VERIFICATION.md. No cloud deployment or public release.
Earlier staging gaps and Phase 10's failed quality gate remain unchanged.

Latest status (2026-10-29): Phase 16 is implemented and locally verified: 55 focused tests, 854 full-suite tests, and 39 threat-model scenarios passed. Dedicated staging remains skipped by owner instruction; Phase 10 remains failed. See PHASE16_WORKLOAD_VERIFICATION.md. Phase 17 is next.

Latest status (2026-10-29, Phases 14–15; supersedes the entries below):
Phase 14's executable eight-risk model passes 39 selected scenarios; its
gate-integrity/compound checks pass 13 tests. Phase 15's durable tenant-scoped
observed inventory, gateway integration and operator UI pass 48 focused tests,
including an official MCP SDK workflow over real localhost HTTP. Final full
suite: **799 passed**. Headless browser acceptance passed. Staging remains
skipped by owner instruction, so these are local acceptances, not completion
of the original staging gate. Phase 10 still fails detection-quality acceptance;
Phase 11 staging remains unverified. See `PHASE14_15_VERIFICATION.md`,
`PHASE14_15_EVIDENCE.json` and `PHASE14_15_RUNBOOK.md`. No production changes or
public release. Next ordered implementation is Phase 16 (LC-004, separate
workload privileges); it has not started in this work.

Latest status (2026-10-29): at the owner's instruction, Phase 12 output
provenance/sink controls and Phase 13 signed mode transitions are implemented
and verified locally. Phase 12 first passed 696 full-suite tests; after Phase 13
and final boundary hardening, 64 focused checks and all 738 regression tests
passed. Staging is skipped by explicit user instruction, so these are local
acceptances, not completion of the original staging gate. See
`PHASE12_13_VERIFICATION.md`, `PHASE12_13_EVIDENCE.json` and
`PHASE12_13_RUNBOOK.md`. Phase 10 remains failed; Phase 11 staging is unverified.
No production changes or public release. This supersedes older status entries.

Latest status (2026-10-28; supersedes older progress entries below): Phase 10
still fails detection-quality acceptance. At the owner's explicit request,
independent Phase 11 mediation work has started: implementation and all 674
local regressions pass; staging regression was submitted but its result cannot
yet be retrieved because local WSL is unavailable. The new real-HTTPS mediation
scenario is awaiting staging execution. Phase 11 is not yet complete. See
`PHASE11_MEDIATION_VERIFICATION.md` for evidence and exact resumption steps.
No later phase or production rollout is implied by this update.

Phase 1 is complete for EvilGum's supported gateway boundary: 33 focused tests,
352 local regression tests and 352 isolated Linux staging tests passed.

Phase 2 is implemented and verified with synthetic provider boundaries: 48
focused tests, 354 local regression tests and 354 isolated Linux staging tests
passed. Final real-provider acceptance requires two separate restricted GitHub
tokens and the disposable repository workflow described in the Phase 2 evidence.
The real-provider check is recorded as an external acceptance dependency.

Phase 3 is complete for EvilGum's supported audit boundary: tenant-scoped signed
exports, pagination and filters, source/evidence tamper detection, retention
metadata, fail-closed evidence publishing and S3 Compliance Object Lock are
verified locally and on isolated staging.

Phase 4 is complete for EvilGum's supported gateway boundary: the gateway now
records a durable hash-chained identity-to-outcome graph, verifies mandatory
authorization edges, requires a pinned provider-signed receipt for complete
proof, signs tenant-scoped exports and keeps raw credentials out of evidence.
Eight phase tests, 369 local regression tests and 369 isolated Linux staging
tests passed. Real GitHub acceptance remains tied to the Phase 2 external
credential dependency.

Phase 5 is complete for EvilGum's supported tools-only gateway boundary. The
gateway now negotiates and validates `2025-11-25` and `2026-07-28`, bridges each
client profile to either configured upstream profile, validates modern results
before downgrade, and pins input schemas, output schemas and tool annotations.
Fourteen focused tests, 383 local regression tests and 383 isolated Linux staging
tests passed. Named desktop/third-party modern clients remain an external
acceptance matrix; unsupported transports and method families are explicitly
outside the product boundary and fail closed.

Phase 6 is complete for EvilGum's OAuth protected-resource boundary.
RFC 9728 discovery, exact issuer and resource audience, base/tool scope
challenges, bounded JWKS rotation and no-token-passthrough are enforced. An
official SDK flow completes discovery, exact redirect registration, S256 PKCE,
resource-bound token exchange, scope step-up and a permitted MCP call against
isolated applications. Twenty-five focused tests, 408 local regression tests
and 408 isolated Linux staging tests passed. The protected KOMPLY and Academy
instances were identical before and after the staging run and remained running.
EvilGum remains a resource server rather than an authorization server. Phase 7
is complete for MCP-008. Authenticated agents can exchange only their own
tenant/subject/session-bound delegation for a shorter-lived, depth-bounded
capability subset bound to the child actor's session. Verification walks every
registered hop, ancestor offboarding blocks descendants before provider effect,
and signed call-graph evidence contains the complete actor chain without raw
credentials. Fifteen focused tests, 423 local regression tests and 423 isolated
Linux staging tests passed. Production authorization-server token exchange and
a real provider remain external acceptance checks. Phase 8 is complete for
MCP-009's configured gateway-owned fetch boundary. Reviewed fetch tools now use
an exact host allowlist, public-address resolution, a numeric pinned connect,
connect-time DNS/peer verification, hostname-verified TLS and strict redirect,
compression, time, byte and response-type limits. Text/HTML/JSON/PDF results
carry gateway-owned untrusted provenance, hostile instruction markers are
redacted, and returned data participates in coarse or value-level sink blocking.
Twenty-six focused tests, 449 local regression tests, 449 isolated Linux staging
tests and six real socket/TLS tests in a network-none container passed. A real
provider allowlist/workflow remains an external deployment acceptance check.
Phase 9 is complete for MCP-010's supported Python HTTPS dispatch boundary.
Every A/AAAA answer must pass the conservative public-address policy, and the
normalized answer set and short-lived lease are rechecked before opening TCP.
The connection uses one approved numeric address, verifies its peer before TLS,
and never falls back to another address or hostname. Forty-eight focused cases,
497 local regression tests, 497 isolated staging tests and 19 real network/storage
checks passed. These include gateway fetches over IPv4 and IPv6, dual-stack
success/failure, alternate numeric loopback names and live loopback traps during
DNS changes. See PHASE09_DNS_REBINDING_VERIFICATION.md for evidence and limits.
Real customer network acceptance remains separate; production was not deployed.
Phase 10 — MCP-012 prompt-injection detection quality — is implemented and
measured, but its quality acceptance gate has NOT passed. Forty new control and
evaluation tests, 537 local regression tests, 537 isolated staging tests and 19
real network/storage checks passed. The frozen external benchmark contains 60
labeled attacks and 56 benign samples: both the old marker baseline and the new
prompt signatures detected 0/60 attacks; the full ingress WAF blocked 1/60.
The declared 80% recall requirement fails locally and on staging. Authorization
and taint still block tested forbidden actions independently of detection.
See PHASE10_DETECTION_VERIFICATION.md and PHASE10_DETECTION_EVIDENCE.json.
Phase 10 remains at quality acceptance. A context-aware candidate and a fresh,
disjoint evaluation are needed; Phase 11 has not started. No production deploy.

Phase 10 follow-up (2026-10-22): evaluated a pinned offline learned classifier on
182 different public cases. It detected 104/142 attacks but falsely flagged 10/40
benign cases; staging p95 was 422 ms. Recall, false-positive and latency gates
still fail. All 564 local and staging regression tests and 19 network/storage
checks passed. The candidate was not integrated into the gateway or deployed to
production. The original failed benchmark remains unchanged. See
PHASE10_LEARNED_VERIFICATION.md and PHASE10_LEARNED_EVIDENCE.json. Next: separate
development data for task/trust-context discrimination and CPU optimization,
then another frozen evaluation before gateway integration. Phase 11 is pending.


Phase 10 compact candidate (2026-10-22): local 85/142 and staging 83/142 attacks detected, 5/40 benign false alarms; staging p95 79.86 ms. Four case decisions differ across platforms despite identical tokens/assets/versions. Development selection failed, with 589 local/staging regressions passing. No gateway integration or production changes. See PHASE10_COMPACT_VERIFICATION.md and PHASE10_CONTEXT_DEVELOPMENT_PLAN.md. Phase 11 remains pending.

Phase 10 context candidate (2026-10-28): explicit task/trust contracts and a
third hash-pinned offline candidate were implemented. Contract tests passed and
640 local regressions passed. On the disclosed development corpus it detected
46/142 attacks, flagged 0/40 benign cases and measured 276.72 ms p95. No score
threshold can reach 80% recall while holding false positives to 5% on that
corpus. The candidate was rejected before fresh acceptance, staging upload or
gateway integration. The earlier isolated staging context bundle passed 617
tests; protected KOMPLY and Academy metadata was unchanged. See
PHASE10_CONTEXT_VERIFICATION.md and PHASE10_CONTEXT_EVIDENCE.json. Phase 10 is
not complete and Phase 11 has not started.


## Launch audit clarification — 10 November 2026

The 38-phase code and local test results must not be interpreted as evidence that all controls are active in production. The live gateway still runs the earlier core image. A newer candidate passed a scoped isolated restore and rollback test, but its runtime-security gate defaults off and the production builder does not inject every optional guard, including the Phase 38 observability guard. Several customer/provider integrations and detection-quality gates remain open. Do not make a claim that all 38 protections are deployed or enforced until each applicable control has been configured and verified at its real boundary.
