# Gateway closure progress — 18 October 2026

## Scope and honest completion boundary

The requested work targets controls EvilGum can enforce on traffic routed through its gateway and supported adapters. It cannot retrospectively secure an unmediated desktop, another vendor's OAuth client, every cloud credential, or a Kubernetes deployment without an actual integration. The 48 atlas records combine those external concerns with gateway controls. Do not relabel a broad record as completely solved merely because its gateway portion passes.

This implementation is in the core checkout and dedicated staging test runner only. It has not been rolled out to existing EvilGum production. KOMPLY and Academy are excluded.

## Changes completed in this pass

| Control | Implementation and verification | Boundary |
|---|---|---|
| Tool argument validation | Observed/pinned input schemas now validate arguments before forwarding. Tests cover exact constants, integer bounds, required fields, extra properties, and unchanged legitimate payloads. | Bounded offline schema subset; unsupported constraints are rejected, never silently stripped. Real n8n/Gemini compatibility is pending. |
| Tenant identity | Production configuration loading now defaults `GATEWAY_REQUIRE_TENANT=true`. Missing, malformed and conflicting tenant aliases are rejected in strict mode. Equal agent names in different tenants do not share tool grants. | Legacy directly constructed configurations can retain default-tenant behavior; a deployment must use strict mode for multi-tenant claims. |
| Real transport validation | Isolated staging tests exercise genuine TCP/TLS, certificate/hostname rejection, response-size rejection, redirect refusal and resolver rebinding before HTTP. | Public-shaped address is assigned only inside a network-none container. System resolver uses its private hosts file; this is not external DNS infrastructure or dual-stack certification. |
| Real Redis behavior | Atomic rate limiting and namespace isolation, concurrent revocation epochs, fencing, Redis crash/AOF recovery and gateway denial during a real Redis outage passed. | Fleet primitives are still not a multi-node gateway implementation. Single-worker restriction remains. |
| Independent effect oracle | Separate provider process commits its own SQLite effects. Tests independently inspect that DB after allowed/denied/replayed calls and a timeout after commit. Direct unsigned test-provider calls fail. | This is a disposable test destination, not independent acceptance against GitHub or a customer provider. |

## Evidence

- Local complete suite: **346 passed, 3 warnings, 53.82 seconds**.
- Clean Linux staging suite: **346 passed, 4 warnings, 26.11 seconds**, SSM command `36047b0a-b17d-429c-bd62-96e94252c838`.
- Supplemental actual TLS/Redis suite: **5 passed, 1 warning, 5.60 seconds**, SSM command `6ad4e018-2971-4361-9907-4771aa4c5aad`.
- Warnings concern SDK settings annotations, deliberately weak keys used by rejection tests, and a newer Starlette test-client deprecation on clean installation. They are not silently counted as failures or certification.
- Per-record evidence and remaining acceptance cases: [48-record review](ATLAS_48_COVERAGE_REVIEW.md). Source/test digests and passing test references are retained in its JSON companion.

## Schema compatibility contract

The validator supports basic types, enum/const, object properties/required/additionalProperties, numerical bounds, string lengths, array items/prefixItems/length/uniqueness, and bounded allOf/anyOf/oneOf/not/if/then/else. If declared, the dialect must be JSON Schema draft 2020-12. Annotation keywords do not grant permissions.

References, remote schema retrieval, regular expressions, formats, unknown validation keywords and excessive complexity are refused. This is an intentional compatibility limit: do not remove a rejected constraint just to make a tool work. Add and test a safe implementation first, or keep that tool unavailable. Schemas are copied when observed; later in-memory mutation cannot weaken them. Pin drift quarantines the tool.

Limits: schema 1,024 JSON nodes / depth 20; arguments 4,096 nodes / depth 24; individual strings and keys at most 16,384 characters. Nonfinite JSON numbers are rejected. Input checking is enforcement-mode behavior; shadow mode records a denial without preventing it. Runtime approvals require enforce mode.

## Deployment prerequisites before a later production rollout

1. Confirm real IdP tokens carry the intended `tenant`, `org` or `tid` claim. If more than one is present, they must agree. Do not disable strict tenant handling on a multi-tenant deployment to conceal a mapping problem.
2. Review real tool schemas for supported keywords before enabling new argument checks. Pin and observe the exact reviewed tools. Fail closed for unsupported schemas.
3. Enable runtime security, exact action policies, required audit and enforce mode; use persistent security state and pinned receipt/signature trust as documented. Test the actual configuration, not just defaults.
4. Keep the single-worker lock. No HA or distributed scale claim is justified by Redis primitive tests.
5. Production rollout, customer data migrations and all other products remain outside this change.

## Remaining work, separated from credentials

**Needs the deferred external input:** disposable GitHub repository, restricted token stored privately, and a named real MCP client. Then run native read/write acceptance, denied/replayed calls, independent repository inspection, timeouts and revocation. No real provider compatibility is claimed until then.

**Still engineering work:** native downstream-user permission evaluation; provider-specific business-state preconditions; comprehensive observation collectors and bypass inventory; mandatory controls for alternate execution paths; additional OAuth/CI/Kubernetes integrations where selected; distributed durable gateway state and multi-node failover; external audit retention/access controls; representative detection quality and multi-step dataflow evaluations. These are not solved by supplying a token, and are not marked complete.

**Needs customer/external assurance:** actual workload and capacity targets, customer workflow acceptance, independent security assessment, and operational ownership/SLO decisions. A three-minute synthetic workload cannot establish enterprise availability or maximum capacity.

Next order: (1) real GitHub acceptance when access is available; (2) provider permission and bypass enforcement for that exact workflow; (3) shared-state architecture and node-failure tests; (4) external review and limited customer pilot. Keep the atlas updated with evidence, not a percentage inferred from test counts.

## Sustained real-service result

The three-minute single-worker check passed: 300 baseline requests plus one post-revocation request, ten concurrent clients, 150 allowed effects, zero denied effects, zero effects after the completed revocation, valid audit chain. p95 0.816 seconds; maximum 0.873 seconds. This does not test cancellation of an already executing provider operation. SSM command `626431f0-6e93-4e81-937c-5f4173c57b01`. Full evidence: [JSON report](GATEWAY_CLOSURE_EVIDENCE.json).
