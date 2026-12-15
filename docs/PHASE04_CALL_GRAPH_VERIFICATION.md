# Phase 4 — MCP-004 proof security and call graph

## Enforced property

For every protected tool call, EvilGum can produce a tenant-scoped Ed25519-signed
lineage export. A complete proof requires the following linked nodes:

1. authenticated workload identity;
2. exact policy decision and resource digest;
3. required delegation and one-time approval evidence;
4. gateway intent and argument digest;
5. a receipt signed by the pinned provider key; and
6. a terminal provider outcome.

The durable event chain hashes each event and its predecessor. The verifier also
checks the graph edges, tenant and intent scope, required approval/delegation
nodes, receipt-to-intent edge, outcome edge, and agreement between receipt and
terminal state. Missing provider evidence remains explicitly incomplete; an
accepted request is never presented as a verified completed action.

The graph stores identifiers and digests. It does not store bearer tokens,
approval tokens, delegation tokens or raw action arguments.

## Operator contract

Configure runtime security with:

- `CALL_GRAPH_PRIVATE_KEY_FILE`: a file containing a raw 32-byte Ed25519 private key;
- `CALL_GRAPH_KEY_ID`: the identifier of the corresponding verification key;
- `CALL_GRAPH_REQUIRED=true`: fail startup when proof signing is not configured.

An authorized tenant operator exports a proof with
`POST /admin/security/lineage/export` and JSON `{"intent_id":"..."}`. The API
can only read the caller's tenant.

## Verification

- Phase-specific tests: 8 passed.
- Runtime, receipt and Phase 4 boundary tests: 41 passed.
- Complete local regression: 369 passed, 119 warnings, 58.39 seconds.
- Isolated EvilGum staging: 369 passed, 4 warnings, 30.09 seconds.
- Staging SSM command: `79a75be4-354f-4c5a-8bc9-bc7d9ca9cae7`.
- KOMPLY and Academy before/after EC2 state: unchanged and running.

The provider receipt verifier uses independently pinned Ed25519 provider keys.
Staging used an isolated provider signer and actual Linux/SQLite process
boundaries. Acceptance against a real GitHub workflow remains conditional on
the disposable repository and restricted credentials already recorded for
Phase 2; no production system was used for this test.
