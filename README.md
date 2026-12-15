> Phase 1 update (2026-09-21): supported single-worker durability/recovery checks pass. Core: 166 passed, 1 expected failure; enterprise: 20 passed. Read [Phase 1 operations](PHASE1-OPERATIONS.md) for required storage, recovery-epoch JWT claims and deployment limits. Public packaged release remains Phase 2.

> AI Agent Security roadmap update (2026-10-17): exact action/resource authorization is available as a local, opt-in control. Set `ACTION_POLICY_PATH` to a reviewed JSON policy and `ACTION_POLICY_REQUIRED=true` to make startup fail unless it is enabled. See `examples/action-policy.json` and `docs/PHASE1_ACTION_AUTHORIZATION.md`. This has not been deployed.

The complete local AI Agent Security implementation plan and per-phase verification reports are under `docs/AI_AGENT_SECURITY_IMPLEMENTATION_PLAN.md` and `docs/PHASE*_VERIFICATION.md`. The added engines cover signed path attribution, one-time approvals, attenuated delegation, provider outcome reconciliation, transform-aware data flow, signed supply-chain manifests, adapter/OAuth/SSRF boundaries, and fleet coordination primitives. These local results are not a production or third-party certification.

> Proof lineage (Atlas Phase 4): when runtime security is enabled, set `CALL_GRAPH_PRIVATE_KEY_FILE`, `CALL_GRAPH_KEY_ID`, and `CALL_GRAPH_REQUIRED=true` to require signed, tenant-scoped identity-to-provider-outcome evidence. See `docs/PHASE04_CALL_GRAPH_VERIFICATION.md`. This change is verified locally and on isolated EvilGum staging; it has not been deployed to production.

> MCP compatibility (Atlas Phase 5): `/mcp` accepts the bounded tools-only
> profiles for both `2025-11-25` and `2026-07-28`, with explicit negotiation,
> bidirectional upstream translation and pinned input/output schemas. Configure
> the upstream side with `MCP_UPSTREAM_PROTOCOL_VERSION`. See
> [`MCP-COMPATIBILITY.md`](MCP-COMPATIBILITY.md). This has not been deployed to
> production.

> OAuth protected-resource security (Atlas Phase 6): optional OAuth mode
> publishes RFC 9728 metadata and enforces exact issuer, resource audience,
> base scopes and per-tool step-up scopes on `/mcp`. The official Python SDK
> completes discovery, DCR, S256 PKCE and a resource-bound tool call in the
> isolated test flow. See [`docs/PHASE06_OAUTH_VERIFICATION.md`](docs/PHASE06_OAUTH_VERIFICATION.md).
> This has not been deployed to production.

> Delegated identities (Atlas Phase 7): an authenticated agent can exchange
> only its tenant/subject/session-bound EvilGum delegation for an attenuated
> child token. Every hop is verified, ancestor offboarding revokes descendants,
> and the signed call graph records the complete actor chain. See
> [`docs/PHASE07_DELEGATED_IDENTITIES_VERIFICATION.md`](docs/PHASE07_DELEGATED_IDENTITIES_VERIFICATION.md).
> This has not been deployed to production.

> SSRF and hostile tool output (Atlas Phase 8): an explicitly configured URL
> reader executes inside EvilGum using public-only DNS, numeric address pinning,
> connect-time DNS/peer verification, hostname-verified TLS and strict response
> bounds. Returned text and PDF content carries untrusted provenance, is scanned,
> and taints later sink decisions. See
> [`docs/PHASE08_SSRF_TOOL_OUTPUT_VERIFICATION.md`](docs/PHASE08_SSRF_TOOL_OUTPUT_VERIFICATION.md).
> This has not been deployed to production.

<div align="center">

# EvilGum — Security Gateway for MCP

**An experimental security gateway for MCP tool traffic.**
It checks identity, tool permissions, schema pins, and configured data-flow policies. Public beta readiness is still being verified; see [BETA-READINESS.md](BETA-READINESS.md) for supported scope and release gates.


</div>

---

## The problem

MCP lets an AI agent use real tools — read files, send email, query databases, run commands. Applications still need to choose and enforce tool permissions and data-handling policies. A single poisoned tool description or a hijacked agent can read a secret and exfiltrate it, or run a destructive command.

## What EvilGum does

The `/mcp` endpoint supports bounded tools-only profiles for MCP 2025-11-25 and
2026-07-28 over stateless JSON HTTP. The legacy profile is also tested with the
official Python SDK 1.26.0. See [MCP-COMPATIBILITY.md](MCP-COMPATIBILITY.md) for
the exact method, schema and bridge matrix.

```mermaid
flowchart LR
    A[AI agent] -->|tool call| G[EvilGum :8080]
    G -->|allowed| M[MCP tool servers]
    G -.->|blocked| X[✕ denied + logged]
```

Every tool call passes through the gateway first, which checks: *is this identity real? is this agent allowed this tool? is a tainted session trying to exfiltrate? is this an injection or a rug-pull?* — then forwards it or blocks it.

## Controls

| Control | What it does |
|---|---|
| **Identity** | Asymmetric JWT (RS256/ES256), enforced `exp`/`aud`/`iss`; refuses to start on weak config |
| **Authorization** | Per-tool RBAC, scope-based admin, cryptographic capability tokens (macaroons) that only attenuate |
| **Information-flow control** | Capability taint blocks read-then-exfiltrate chains; optional value-level tracking of source data into sinks |
| **Rug-pull prevention** | Calls require an approved pin matched against the live tool listing. A changed description, input/output schema or annotations quarantines the tool when a listing is observed. High-impact tools are re-observed before a call once their observation is older than 5 minutes (`SCHEMA_PIN_MAX_AGE_SECONDS`), and fail closed if that refresh is unavailable. Pins cover advertised metadata only: a server can change what a tool does without changing its schema, and no schema check detects that |
| **DLP & WAF** | PII redaction on tool responses; injection / SSRF / traversal / log4j signatures with a recursive decoder |
| **Transport & resilience** | Verified mTLS, secrets from env/KMS, **fail-closed** on backend outage |
| **Observability** | Hash-chained **tamper-evident audit log**, Prometheus metrics, real-time exfil/rug-pull alerts |

## Verification

Local regression run on 2026-09-21: **166 passed, 1 expected failure**. This is test evidence, not external validation or proof of complete attack prevention. The expected failure concerns re-encoded data bypassing value tracking.

Historical benchmark scripts remain in the repository, but their numerical claims were not re-certified for this change.

```bash
python -m pip install -e ".[dev,integration]"
python -m pytest -q
```

## Quickstart

Use the versioned developer-beta assets and [release instructions](RELEASE.md). The [disposable quickstart](release/QUICKSTART.md) runs allow/deny/audit and recovery checks with synthetic credentials. Public candidate availability and evidence are recorded in the release; a source checkout alone is not installation validation.

```sh
# After installing the released wheel and hash-locked runtime dependencies:
evilgum --version
evilgum init-config --directory ./deployment
```

For an actual deployment, follow [PHASE1-OPERATIONS.md](PHASE1-OPERATIONS.md). Production uses /mcp; /rpc is disabled. Configure trusted JWT eg_epoch claims, review tenant grants and pins, then complete tools/list before calls. The one-worker deployment uses durable local SQLite storage. Stateful upstream sessions (`MCP_UPSTREAM_STATEFUL_EXPERIMENTAL=true`) are experimental and off by default; see [docs/EG-24-25-PINS-AND-SESSIONS.md](docs/EG-24-25-PINS-AND-SESSIONS.md).

## Open-core

EvilGum's engine is free and open (Apache-2.0). Commercial deployment and management features are planned; availability is not established by this repository — [get in touch](https://faseel.app/evilgum) or email [info@faseel.app](mailto:info@faseel.app).

## Status

Developer-beta release candidate. Local security and container persistence/recovery checks pass. See RELEASE.md for packaging evidence and remaining outside-tester acceptance; broader client compatibility and enterprise pilot validation remain open. See [`SECURITY.md`](SECURITY.md).

## License

[Apache-2.0](LICENSE) © Faseel
