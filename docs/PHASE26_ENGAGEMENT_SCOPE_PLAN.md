# Phase 26 — exact engagement boundaries, local increment

Action bindings can contain `engagement_scope` with exactly id, tenant,
starts_at, expires_at and targets. Timestamps are integer UTC epochs and the
positive window is at most 30 days. Targets are explicit address/port pairs.

```json
"engagement_scope": {
  "id": "eng-1", "tenant": "customer-a",
  "starts_at": 1793664000, "expires_at": 1793667600,
  "targets": [{"address":"192.0.2.10","port":443}]
}
```

The example uses a documentation address and illustrative timestamps, not an
authorized real target. Operators must supply the actual approved scope.
Bind resources exactly as engagement_id:engagement_id, address:address and
port:port. Keep existing tenant/agent/tool/action grants; set require_approval
where needed. Arguments contain exactly engagement_id, address and port.

Only canonical literal IPs and integer ports 1..65535 are accepted. No DNS names,
CIDR ranges, wildcards, mapped IPv6, multicast, unspecified addresses or extra
URL/command fields. Exact unicast private targets can be explicitly authorized;
this is an engagement allowlist, not the public-web SSRF policy.

## Enforcement

ActionPolicyEngine validates the scope and narrows even wildcard action grants
to the exact tenant, engagement, target and active time window. Scoped tools
require runtime security. Existing approval binding includes all target values.
For signed manifests, place these bindings in the existing signed action-policy
artifact and enable mandatory signatures; this increment does not force signing
for every legacy action-policy deployment.

ScopedTestAdapter uses mandatory signed mediation, exact policy authorization,
durable intent reservation, expiry recheck and a second engagement-window check
immediately before calling backend.run_exact. The backend receives only tenant,
intent_id, action, engagement_id, literal address and port. It must enforce the
specified action and target without redirects, discovery fanout or arbitrary
commands. The supplied implementation never launches a scanner or opens a target
connection; concrete testing-tool backends remain to be implemented.

## Remaining boundaries

No real pentest/scanner integration, gateway-to-scanner HTTP service, complete
engagement management UI, legal authorization verification, signed outcome
receipts or independent target-effect verification. A time window prevents
new dispatches; it does not stop a long-running scan already started. A trusted
backend could violate its contract; sandbox/network containment needs separate
deployment verification. Scope revocation uses existing tool/agent containment
and reviewed policy updates; no new engagement-ID kill switch is provided.

Local synthetic provider tests only; real tooling and staging TLS/storage remain
pending. Broad RTS-004 is partial. Earlier phase gates remain open. No cloud,
KOMPLY, Academy, production, commit/push or public release changes.
