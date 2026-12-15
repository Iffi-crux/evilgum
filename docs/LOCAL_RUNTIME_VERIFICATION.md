# Local gateway verification — 17 October 2026

Scope: EvilGum core checkout only, synthetic credentials and provider data. No AWS, production, KOMPLY, Academy, or customer systems were accessed or changed in this work.

## What is now enforced

With `RUNTIME_SECURITY_ENABLED=true`, requests through `/mcp` pass existing authentication, RBAC, action policy, schema and taint checks before the new runtime gate. Required approval/delegation bindings cannot silently run without that gate. The runtime requires enforcement mode and durable audit; guarded batch/legacy requests are rejected.

The runtime checks emergency agent/tool revocation, verifies delegation against the authenticated tenant and agent, and consumes an approval bound to exact action, resources and argument digest. It records action coordinates and policy version, creates a durable intent, and sends a gateway-generated attestation to the configured upstream. Caller authorization, approval and delegation headers are not forwarded.

`ACCEPTED` means a valid transport response was received, not that a business action completed. A transport failure after dispatch records `UNKNOWN`; the gateway does not retry the action. Configured providers can return an Ed25519-signed receipt in `X-EvilGum-Receipt`. A valid receipt may mark the exact intent `COMPLETED`, `REJECTED`, or `ROLLED_BACK`. Invalid receipts result in `UNKNOWN` and an explicit uncertain-outcome response. Storage failures after dispatch also tell clients execution may have occurred, rather than inviting a blind retry.

Provider public keys are pinned using optional `PROVIDER_RECEIPT_KEYS_FILE`, a JSON array of `provider`, `key_id`, and `public_key_base64` objects. The provider identity must equal the configured upstream URL. Signatures cover the exact intent ID, tenant, agent, tool, action, resources digest, argument digest, policy version, event ID, state and bounded validity interval. Domain separation is `evilgum-provider-receipt-v1` followed by a zero byte. The envelope and payload format is defined in `interceptor/provider_receipts.py`; synthetic signing examples are in `tests/test_provider_receipts.py`. Keys are never accepted from caller headers.

Receipt verification authenticates a statement by the configured provider; it does not independently inspect the provider's database. Real provider adapters must implement this contract or an authenticated equivalent. A trusted local reconciliation process can use `reconcile_receipt` for delayed receipts; no unauthenticated webhook endpoint has been added. Event reuse with changed contents is rejected, including across different intents.

## Local configuration

Use an isolated data directory and local synthetic provider. Set `ACTION_POLICY_PATH` to an enabled policy, `RUNTIME_SECURITY_ENABLED=true`, and `DELEGATION_SECRET_FILE` to a private file containing at least 32 random bytes. Existing enforcement and required-audit configuration must also be enabled. Tool bindings may set boolean `require_approval` and `require_delegation` flags. Secret files and generated state must not be committed.

An operator UI is available at `/operator`; issuance and revocation APIs require an authenticated admin scope and derive the tenant from the principal. The browser keeps credentials in memory. Delegations also bind the authenticated session. Persist and back up the existing `security.db`; it now contains these security tables as well. This implementation remains single-worker and is not enabled in any deployed environment by this change.

## Evidence

Final full regression: **317 passed, 0 failed, 3 warnings in 41.55 seconds** on 17 October 2026. Warnings came from an SDK settings forward reference and deliberately weak-key authentication attack tests. `git diff --check` also passed. This supersedes the earlier 77-module-test snapshot as the current test result; it does not mark all nine phases complete.

- `test_runtime_security.py`: actual HTTP gateway pipeline to a fake provider, asserting provider execution or zero effects. Cases include allow, replay, changed arguments, absent approval, revoked delegation, wrong tenant/subject, unavailable store/audit, rejected batch, absent runtime and emergency revocation.
- The same file uses the official MCP SDK and a real FastMCP server on isolated loopback TCP: initialize, discover, approved call succeeds, replay fails, exactly one provider execution.
- `test_review_regressions.py`: persisted attribution replay protection, provider/agent/argument binding, idempotent observations, independent SQLite approval consumers (16 attempts, one winner), supply-chain version floor across restarted verifiers, taint counterexamples, namespace collisions and invalid configuration.
- Delegation revocation survives reopening the database and is visible to an already-open independent authority. Approval expiry is exclusive at the expiry timestamp.
- Existing SDK transport, authentication, schema, taint, audit and recovery regressions remain included in the complete pytest run.
- `test_provider_receipts.py`: valid provider receipt through the HTTP gateway, forged signature, wrong tenant/agent/tool/action/resource/arguments/policy/intent/provider, expired/future receipt, unknown signing key, receipt replay after reopening storage, and delayed reconciliation from `UNKNOWN`.

Reproduce with the project test dependencies installed:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
python -m pytest -q -p pytest_asyncio.plugin --tb=short
```

## What remains before calling the full platform complete

| Area | Remaining work / boundary |
|---|---|
| Coverage | The ledger accepts trusted provider observations; no real provider collector or inventory crawler is integrated. `PROTECTED` is attribution of an observed event, not proof that all provider traffic was observed. Empty reports are incomplete. |
| Approval workflow | Authenticated tenant-scoped operator UI/API is implemented and tested, including containment and revocation. Real operator acceptance and credential delivery remain. |
| Delegation | Workload/session attestation and cross-system identity federation. Current chain checks bind to existing authenticated tenant/agent identity. |
| Outcomes | Signed receipt verification is connected and tested with a synthetic provider. Real provider-specific completion semantics, receipt production and scheduled reconciliation jobs remain. HTTP success alone is still only `ACCEPTED`. |
| Data flow | Fingerprinting covers tested literal/common encoded/chunked values and keys, not arbitrary transformations. Exhausted fingerprint budgets conservatively deny sinks when source fingerprints exist. Coarse mode remains the production-required profile. |
| Supply chain | Signed action-policy loading is connected to startup with pinned keys and durable monotonic version checks. Remote executable artifact deployment remains outside this scope. Signed manifests do not prove what a remote server is executing. |
| Adapters | A GitHub Issues adapter and socket-level HTTPS destination pinning are implemented and tested against synthetic provider responses. Real disposable GitHub validation is pending. Private Kubernetes and OAuth adapters remain. |
| Fleet | Namespace collision fixed; shared-service worker enforcement, node failures, migrations and load/soak budgets remain. Independent-process approval consumption, crash rollback and SQLite backup/restore are tested locally. Do not remove the single-worker lock. |
| Independent assurance | External penetration testing and real customer workflow acceptance remain. Local tests are evidence, not certification. |

Next implementation order: dedicated staging regression and load evidence; real GitHub workflow acceptance; additional provider adapters and inventory; shared-state fleet integration and node recovery drills. Each requires both allowed and denied effects through the real boundary, and a documented bypass/failure test before its status changes to integrated.
