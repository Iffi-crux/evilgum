# EvilGum AI Agent Security implementation plan

This plan turns EvilGum from a scoped MCP firewall into an AI Agent Security Gateway. Work is local-first. Every phase must pass synthetic malicious and legitimate cases before deployment is considered. Production, customer systems, KOMPLY, Academy, and cloud infrastructure are outside this plan until separately authorized.

## Local implementation status — 17 October 2026

The nine-phase plan is NOT complete. The original 77 isolated tests established module behavior, not end-to-end enforcement. The follow-up now connects exact authorization, one-time approvals, delegation, signed attribution, and durable dispatch outcomes to the opt-in `/mcp` runtime. See [LOCAL_RUNTIME_VERIFICATION.md](LOCAL_RUNTIME_VERIFICATION.md) for current integration evidence and remaining gates. Supply-chain checks, adapter/OAuth helpers and fleet primitives still need deployment-path integration; passing their tests does not protect traffic automatically.

## Definition of solved

A problem is solved only when all of these are true:

1. The security property and enforcement boundary are explicit.
2. A malicious test reaches EvilGum and is denied before a mock side effect.
3. A matched legitimate test succeeds and records the expected mock side effect.
4. A bypass test proves traffic outside the boundary is identified or documented.
5. The audit event identifies tenant, agent, tool, action, resource, policy version, and decision.
6. Recovery, revocation, and failure behavior are tested where applicable.
7. The supported topology and limitations are documented.

## Phase 1 — exact action and resource authorization

Problems addressed: excessive backend privilege, workflow-aware authorization, broad CI/cloud/Kubernetes authority, and internal tool actions hidden behind one tool name.

- Add a versioned policy engine for tenant + agent + tool + action + named resources.
- Extract action/resource fields through strict per-tool bindings.
- Deny missing bindings, missing fields, unknown tenants/agents, unmatched actions, and unmatched resources.
- Give explicit deny rules precedence over allow rules.
- Log only extracted policy coordinates, never full tool arguments.
- Keep legacy tool-name RBAC as the first gate.

Local acceptance: exact allowed action succeeds; different action, resource, tenant, agent, missing field, and explicit deny all fail before a synthetic side effect.

## Phase 2 — enforcement-path and shadow-agent inventory

Problems addressed: direct API-key bypass, local MCP configuration, internal workflow calls, unregistered tools, and incomplete post-consent visibility.

- Inventory configured clients, agents, MCP servers, credentials, and observed tool calls.
- Compare observed paths with registered gateways and flag unmediated paths.
- Add signed gateway identity headers for supported upstreams.
- Produce a coverage report with protected, unsupported, and bypassed paths.

Local acceptance: a direct mock-provider call is detected as bypass; proxied traffic is attributed to one gateway and one policy version.

## Phase 3 — durable approvals and containment

Problems addressed: approval latency, approval nodes that miss internal calls, and high-risk autonomous actions.

- Create exact-action approval objects bound to tenant, agent, tool, action, resources, argument digest, expiry, approver, and one execution.
- Deny replay, modified arguments, expired approvals, and approvals issued for another tenant.
- Add emergency tenant/agent/tool revocation with immediate shared-state invalidation.

Local acceptance: approved action runs once; replay, mutation, expiry, and cross-tenant use fail before side effects.

## Phase 4 — delegation and workload identity

Problems addressed: agent-to-agent delegation, trust propagation, bootstrap credentials, and cross-system revocation.

- Represent delegation chains with attenuated capabilities and expiry.
- Bind agent identity to workload and session rather than reusable developer keys.
- Reject privilege expansion and unverifiable parent chains.
- Propagate revocation through the delegation graph.

Local acceptance: valid attenuation works; privilege expansion, forged parent, stale chain, and emergency revocation fail.

## Phase 5 — provider-side outcome verification

Problems addressed: gateway logs that do not prove downstream prevention or completion.

- Record intent IDs before forwarding.
- Collect provider receipt/completion IDs through adapters.
- Reconcile intended, accepted, completed, rolled-back, and unknown outcomes.
- Alert on missing or contradictory outcomes.

Local acceptance: mock provider models success, rejection, timeout-after-side-effect, duplicate receipt, and rollback; reconciliation reaches the correct state.

## Phase 6 — data-flow and prompt-injection hardening

Problems addressed: indirect injection, sensitive-data exfiltration, encoded transformations, and coarse-policy false positives.

- Replace token fingerprints with labeled values and transformation tracking.
- Cover encoding, chunking, concatenation, structured extraction, and tool-result injection chains.
- Measure false positives with legitimate source-to-sink workflows.
- Keep a coarse fail-safe option for high-risk environments.

Local acceptance: literal and transformed secrets are denied; matched public/approved data flows succeed; precision and recall are reported.

## Phase 7 — supply-chain and tool integrity

Problems addressed: unchanged-schema malicious behavior, poisoned packages, server replacement, and configuration-triggered execution.

- Pin package/image provenance and tool-server identity in addition to schema.
- Add signed manifests and runtime attestation where providers support it.
- Quarantine identity, binary, package, or behavior drift.
- Scan project MCP configuration before trusted execution.

Local acceptance: schema drift, implementation digest drift, signer change, malicious project config, and rollback attempts are blocked.

## Phase 8 — adapters, compatibility, and sandboxing

Problems addressed: OAuth/client quirks, SSRF, remote/local transports, browser/device control, Kubernetes, CI/CD, and observability queries.

- Add adapters only for paid, validated workflows.
- Start with GitHub/CI and read-only Kubernetes diagnostics.
- Add OAuth redirect/resource validation and bounded SSRF-resistant fetch policy.
- Test each supported client/transport separately; unsupported paths fail closed.

Local acceptance: an adapter matrix shows client, protocol, auth flow, allowed operations, negative cases, and resource isolation.

## Phase 9 — fleet reliability and independent assurance

Problems addressed: single-worker limits, fleet-wide revocation, durable evidence, disaster recovery, and lack of independent effectiveness testing.

- Move security state to shared transactional storage and test concurrency.
- Add signed audit checkpoints, external backup verification, and recovery drills.
- Run performance, chaos, tenant-isolation, and upgrade/rollback suites.
- Commission an independent penetration test before broad enterprise claims.

Local acceptance: multi-worker race tests, state loss, partial outage, restore, revocation latency, and audit verification all meet documented targets.

## Commercial gates

- Phase 1–3: sell a controlled pilot for one validated workflow.
- Phase 4–5: sell enterprise agent identity, authorization, and verifiable execution.
- Phase 6–8: add data protection and provider integrations based on paid demand.
- Phase 9: claim production fleet readiness only after external assurance.

The 48-record audit remains the claim ledger. A verdict changes to `PREVENTED_TESTED` only after its exact acceptance test passes.

