# Phase 22 — exact CI authorization, local increment

CI tools use a `ci_scope` action-policy binding with exact fields:

```json
{
  "static_action": "pipeline.trigger",
  "resources": {"organization":"organization","project":"project","pipeline":"pipeline","ref":"ref"},
  "require_approval": true,
  "ci_scope": {
    "action":"pipeline.trigger",
    "targets":[{"organization":"acme","project":"demo","pipeline":"build","ref":"main"}]
  }
}
```

Only pipeline.read and pipeline.trigger are supported. Every request must contain
exactly organization, project, pipeline and ref. These match one explicitly
configured target; wildcard action grants cannot broaden that set. No arbitrary
URLs, commands, credentials, pipeline parameters or CI configuration are accepted.
Unsupported reference syntax is rejected rather than normalized or interpreted.

Gateway ActionPolicyEngine validates the binding and request. CI-bound tools
require runtime security. Set require_approval on mutation tools as shown to use
the existing exact, one-use approval gate. The operator chooses policy; this
increment does not make approval mandatory for every possible CI configuration.

CIAdapter independently verifies the gateway proof, tenant/agent grants, exact
action and complete resource tuple, policy version and provider binding. It reserves
the proof durably before dispatch, then calls only the matching CIBackend method.
The read path never calls trigger. Timeout burns the proof; reconcile before
creating any replacement action. Each worker owns its ledger connection.

## Provider boundary and remaining gates

CIBackend is a provider-neutral contract, not a CircleCI API implementation.
Provider credentials must reside only in the concrete backend and be scoped
per project/action as supported. That backend must resolve identifiers exactly,
enforce tenant credential separation and persist intent IDs for reconciliation.
The returned backend value is not independently verified provider completion.
Mutable refs such as main do not pin immutable source or pipeline config bytes.

No CircleCI credential, pipeline, Academy build pipeline or cloud resource is
accessed. Vendor API implementation, HTTP adapter wiring, real CI provider
acceptance, receipt verification, immutable source/config pinning, real TLS
staging and gateway-to-adapter end-to-end deployment remain pending. This is
partial NSEC-001 scope, not proof of fixing a specific CircleCI vulnerability.
Earlier phase acceptance gaps remain open. Next ordered work is Phase 23,
short-lived attenuated CI delegation.
