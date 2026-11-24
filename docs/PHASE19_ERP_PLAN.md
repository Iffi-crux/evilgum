# Phase 19: transaction-aware policy and ERP adapter contract

## Local scope

Action-policy bindings may now contain a `transaction_policy`. The gateway
checks it after exact grants and before approval consumption/signing. Missing
runtime security denies a bound transaction tool. Existing tenant/agent grants,
approval and mediation remain required where configured.

Example binding for an adapter tool named `erp_transition`:

```json
{
  "static_action": "invoice.pay",
  "resources": {"company": "company", "transaction": "transaction_id"},
  "require_approval": true,
  "transaction_policy": {
    "companies": ["company-a"],
    "currencies": ["USD"],
    "max_amount_minor": 10000,
    "transitions": [["approved", "paid"]]
  }
}
```

Arguments must contain exactly `transaction_id`, `company`, `currency`,
`amount_minor`, `expected_version`, `from_state` and `to_state`. Amounts use
integer minor units, never float conversion. Currency codes and transition
pairs are exact allowlists. Booleans are not valid integers. Use separate
bindings when currencies require different amount limits. This is a per-action
limit, not an aggregate spending budget.

## Adapter boundary

`interceptor/erp_workflow.py::ERPWorkflowAdapter.execute`:

1. Copy and validate arguments; require an ERP transaction binding.
2. Verify the signed gateway intent and reauthorize its tenant/agent against
   adapter policy, including an exact policy-version match.
3. Reserve the exact signed tool/action/resource/argument intent in the durable
   mediation ledger. Missing, substituted or replayed proofs fail.
4. Recheck proof expiry and invoke the backend conditional transaction once.
5. Validate the returned transaction ID, target state and incremented version.
   An invalid response or timeout is uncertain, not a reason to retry the action.

`ConditionalERPBackend.compare_and_apply` is a contract, not a vendor client.
Implementations must atomically compare persisted tenant/company/transaction,
currency, amount, source state and version, then apply the target state and
increment the version. They must durably deduplicate intents. There is no
read-then-write fallback. Caller-supplied state is a precondition, not evidence.

Each worker must own its mediation ledger connection. Do not share the existing
SQLite CoverageLedger connection across threads. Provider credentials belong
only in the backend adapter. The adapter trusts authorized gateway signatures
as evidence of gateway checks, not as independent human identity verification.

## Acceptance and limits

Local tests cover gateway HTTP enforcement and a separate signed adapter with
a test-only SQLite atomic transaction backend. No SAP, Odoo or other vendor API
is called. No ERP HTTP service or deployment wiring is provided in this phase.
This adapter does not yet issue signed outcome receipts; reuse of the existing
receipt architecture requires further integration.

Remaining: real connector implementation, actual provider conditional-write and
idempotency guarantees, gateway-to-ERP adapter end-to-end TLS test, staging,
credential isolation, signed receipts, independent reconciliation and customer
workflow validation. Multi-step saga rollback, aggregate budgets and financial
compliance certification are outside this increment. Phase 19 remains partial
against the broad SYS-010 record; earlier Phase 10/17/18 gates remain open.

No production, KOMPLY, Academy or other cloud resources are changed.
