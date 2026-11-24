# Phase 18 — signed callback binding and replay protection

## Implemented local scope

Delayed outcome receipts can now reach the runtime through
`POST /admin/security/callbacks/receipt`. This is an authenticated operator/relay
endpoint, protected by the existing admin guard (`mcp.admin`) and tenant boundary.
It is not a generic public vendor webhook or an agent-controlled callback executor.

Request fields are exactly `intent_id` and `receipt`. The latter is the existing
Ed25519 signed receipt envelope. Existing operator body limits apply, and receipt
tokens are limited to 16 KiB. Responses disable caching.

1. Authenticate the operator/relay and derive its tenant.
2. Load the persisted intent, hiding missing and foreign intents behind 404.
3. Verify pinned signer, lifetime, provider, intent, tenant, agent, tool, action,
   argument/resource digests and policy version using ProviderReceiptVerifier.
4. Append an audit event without the receipt token or arguments.
5. Reconcile using RuntimeSecurity.reconcile_receipt and the durable OutcomeLedger.
6. Return the transition or DUPLICATE; conflicting events cannot overwrite state.

Concurrent delivery is serialized by the ledger's SQLite transaction. Reusing
one provider event for a different intent fails. A failure after a committed
ledger update returns an uncertain result: retry only the identical receipt,
never the tool action. Reconciliation can repair missing call-graph evidence on
retry using the existing runtime reconciliation path.

## Local verification plan

HTTP tests cover successful delivery, missing token/scope, tenant mismatch,
coordinate substitutions, signature forgery, expiry/future timestamps, unknown
keys, missing trust, oversized bodies, audit/storage failure, conflicting
transitions, durable reload, concurrent replay and an evidence failure after
ledger commit. An /mcp timeout followed by /admin/security/callbacks/receipt
checks the same persisted intent and asserts the synthetic provider runs once.

## Operational boundary and remaining acceptance gates

- Configure receipt trust using the existing runtime receipt-key configuration.
  Never give an agent the operator/relay credential or receipt signing key.
- This route accepts authenticated relays with existing administrative scope;
  dedicated least-privilege callback service identities remain future work.
- A trusted signature proves a signer's statement, not an independent provider
  database inspection or protection against a compromised signer.
- Direct vendor webhook protocol adapters and third-party callback execution
  remain unimplemented; this route only reconciles outcomes.
- Real TLS/storage staging acceptance and customer-provider workflow remain
  pending. No cloud deployment, production modification or public release.
- Earlier Phase 10 and Phase 17 gaps remain open. This is local Phase 18 scope,
  not a declaration that all of LC-014 is fully solved.
