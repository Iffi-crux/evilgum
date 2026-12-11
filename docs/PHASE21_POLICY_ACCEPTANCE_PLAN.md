# Phase 21: signed policy acceptance and safe forward rollback

## Local startup gate

Configure both `ACTION_POLICY_SIGNATURE_REQUIRED=true` and
`ACTION_POLICY_ACCEPTANCE_REQUIRED=true`, along with the existing policy,
manifest, signature and pinned trust files. Acceptance without mandatory
signatures is rejected at application startup. Missing/invalid tests reject
the candidate before its durable version checkpoint advances.

Add an `acceptance_tests` array to the action-policy JSON before hashing and
signing its artifact manifest. Each case contains exactly:

```json
{
  "id": "reject-other-tenant",
  "tenant": "other",
  "agent": "agent-1",
  "tool": "erp_transition",
  "arguments": {"company": "company-a"},
  "allowed": false
}
```

Use 2–256 uniquely named cases, including at least one allowed and one denied
case. Use synthetic data, not customer arguments or secrets. The entire policy,
including cases, is covered by the existing artifact digest and signature.
No arbitrary test scripts execute. Tests exercise ActionPolicyEngine decisions;
they do not exercise external providers, approvals, schema checks or all layers.

The loader first verifies the signature without persistent mutation, evaluates
cases against the parsed policy from those same bytes, then invokes the existing
transactional monotonic version verifier. A failed candidate cannot consume a
higher version. The checkpoint records accepted policy artifacts, not successful
application readiness or fleet activation.

## Rollout and rollback procedure

1. Prepare a candidate and allow/deny cases; sign its manifest at a higher integer
   revision. Keep the previous signed artifact privately available.
2. Run local regression tests and isolated staging tests before deploying.
3. Load at restart with the acceptance gate enabled; inspect readiness separately.
4. If runtime startup fails after policy acceptance, restore prior rules as a new
   signed artifact with a higher manifest revision. Never lower the checkpoint
   or reuse a revision for different bytes. Rerun acceptance on the restored rules.

The legacy default remains opt-in for compatibility. If acceptance_tests is
present it is validated even when the flag is false. A trusted operator can
still change startup flags; this increment is not configuration tamper resistance.
Use the existing signed mode/configuration controls where applicable.

## Outstanding gates

No hot reload, canary traffic, fleet-wide activation/rollback proof, automatic
health-based promotion, staged public deployment or new signing-key management.
Tests are bounded declared examples, not exhaustive authorization verification.
Staging, real release orchestration and operator rollback drill remain pending.
Phase 21/GOV-013 remains partial. Earlier gates remain open. No cloud, production,
KOMPLY or Academy changes; no commit, push or public release.
