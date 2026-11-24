# Phase 30 — shadow agent discovery and unmanaged activity inventory (ASK-012)

## Objective & Threat Model

Static OAuth client registrations and configured tool catalogs show what permissions
were granted, but fail to show whether downstream provider operations were mediated
by the gateway or initiated directly by unmanaged shadow agents, untracked MCP
installations, or leaked credentials.

Phase 30 provides an independent reconciliation engine that ingests authoritative
downstream provider audit events, compares them against the gateway's mediated
inventory and intent ledgers, and raises unmanaged-agent alerts for any activity
originating outside the gateway's verified policy boundary.

## Architecture & Detection Taxonomy

`ShadowAgentDetector` compares provider-side event feeds against `InventoryStore`,
`IdentityRegistry`, and `CoverageLedger`:

1. **`SHADOW_AGENT`**:
   Downstream activity attributed to an agent or client identity that is not
   registered in `IdentityRegistry` or has never passed gateway authentication.
   *Alert Severity:* `CRITICAL`.

2. **`UNMEDIATED_BYPASS`**:
   A known agent executed a provider action without an associated gateway intent
   or signed mediation marker in `CoverageLedger`.
   *Alert Severity:* `CRITICAL`.

3. **`UNTRACKED_TOOL`**:
   A tool, API method, or repository target was accessed at the provider that is
   not registered in the gateway's approved policy bindings.
   *Alert Severity:* `WARNING`.

4. **`POST_CONSENT_DRIFT`**:
   Downstream activity violates or exceeds the consented action profile or rate
   envelope granted during initial configuration.
   *Alert Severity:* `WARNING`.

## Operator APIs & Audit Evidence

- Reconciler endpoint: `POST /admin/security/shadow-agents/reconcile`
  Accepts external provider event batches and returns classified reconciliation findings.
- Alert query endpoint: `GET /admin/security/shadow-agents/alerts`
  Provides tenant-scoped searchable unmanaged-agent alert records.
- Durable audit trail: All shadow discoveries emit structured alerts with
  evidence digests and timestamps.

## Acceptance Criteria

- Detect shadow agents, unmediated tool calls, and untracked tools when comparing
  independent provider event logs against gateway state.
- Strictly enforce tenant isolation across alert queries and discovery records.
- Full local test coverage and regression passing.

