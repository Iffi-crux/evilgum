# Phase 23 — short-lived, target-bound CI delegation

## Local implementation

On a Phase 22 CI action binding, configure `require_delegation: true` and
`ci_delegation_max_ttl: 60` (integer 1..300 seconds). Keep `require_approval: true`
where human approval is required. Existing action/target grants remain necessary.

Trusted operators construct an exact capability using
`interceptor.ci_adapter.ci_delegation_capability(provider, tool, action, target)`.
The token must contain both the action (e.g. pipeline.trigger) and this capability.
The capability is a domain-prefixed SHA-256 digest of canonical provider, tool,
action and the complete organization/project/pipeline/ref tuple. Possession of
the public digest alone grants nothing: a registered signed delegation is needed.

Use the existing operator delegation API to issue a root with both capabilities,
an authenticated actor/session and an appropriately short TTL. The existing
authenticated delegation exchange API can give a child only a subset of those
capabilities. No new token issuer or public signing key endpoint is introduced.
The capability helper is operator tooling, not a newly added portal UI.

At runtime, before approval consumption and signed provider intent issuance,
EvilGum verifies the full registered delegation chain, exact tenant/agent/session,
action and exact target capability. Every ancestor's original lifetime must fit
the binding limit; future-issued ancestors are denied. Child expiry cannot exceed
parent expiry. Ancestor revocation/offboarding blocks descendants. Missing state
fails closed. Child agents still require their own action-policy grants and
required one-use approval.

## Scope and remaining gates

This is gateway-local capability delegation, not OAuth token exchange with
CircleCI and not delegation of provider API keys. The Phase 22 adapter receives
the signed gateway intent, not delegation tokens; it trusts the gateway's
pre-dispatch checks. Revocation after intent issuance and before adapter use
still has the existing short intent-validity window; no new online adapter-side
revocation lookup is provided.

Exact refs are bound as strings, not immutable commit/config hashes. A CI scope
without ci_delegation_max_ttl preserves the earlier configuration behavior; enable
this field explicitly for protected CI workflows. No automatic deployment change.

Real CircleCI integration, provider credential scoping, real orchestrator/client
exchange, staging TLS/storage, cross-service revocation timing, operator UX and
independent provider verification remain pending. Broad NSEC-002 is partial.
Earlier gates remain open. No cloud, KOMPLY, Academy or production changes.
