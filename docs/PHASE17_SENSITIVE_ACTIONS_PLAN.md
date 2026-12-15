# Phase 17: sensitive actions and approval gates

## Scope of this increment

Connect deterministic sensitive-argument classification to the real tool-call
dispatch boundary. Operators configure each action-policy binding with:

```json
"sensitive_data": {"mode": "approval", "categories": ["email", "us_ssn"]}
```

`block` denies matching calls even with a valid approval. `approval` requires
the existing administrator-issued, exact-argument, tenant/agent/tool/action/
resource-bound single-use approval. Existing require_approval, delegation,
identity and authorization requirements continue to apply. No new public
approval issuer or UI is introduced. Use the existing authenticated admin
approval API; agents must not hold operator credentials.

Classification inspects nested JSON keys/values after Unicode NFKC normalization,
with a 64 KiB argument limit. Only matched category names enter the new audit
event. Arguments are not rewritten after approval. Inspection failures and
missing runtime security deny dispatch. Configure this on an enabled action
policy and run with enforced gateway controls; direct provider credentials
remain outside this boundary.

## Verification

Tests must observe upstream effects through /mcp, rather than only classifier
return values. Exercise hard block, missing approval, exact approval, replay,
changed arguments, other tenant/agent, revocation, expiry, durable reload,
missing runtime, audit failure, clean calls and uncertain transport outcomes.
Run all existing tests after focused checks. Never deploy to production as
part of this increment.

## Remaining acceptance gates

- Isolated staging verification with real storage and TLS is not run.
- Broader PII categories, encoded/obfuscated values, multilingual names and
  addresses are not covered by these two pattern checks.
- No new human review inbox/notification UX; operator approval remains API based.
- Real customer workflow and independent provider credential-boundary verification
  remain required before claiming customer protection.
- Phase 10 quality gate remains failed; this does not repair injection detection.

Phase 17 remains partial against the broad LC-009 record until its remaining
acceptance gates are resolved. Phases 18–38 are not implied complete.
