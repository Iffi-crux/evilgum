# Isolated GitHub adapter validation

The adapter supports issue listing and issue creation in explicitly allowed disposable repositories. It is not a general GitHub proxy. Real GitHub validation remains pending owner-provided credentials; the automated test uses synthetic provider responses.

Run `uvicorn interceptor.github_adapter:build_github_adapter --factory --host 127.0.0.1 --port 8091` in an isolated environment with:

- `GITHUB_READ_TOKEN_FILE`: private file containing a fine-grained token restricted to the approved repositories with Issues read-only permission.
- `GITHUB_WRITE_TOKEN_FILE`: separate private file containing a fine-grained token restricted to the approved repositories with Issues read/write permission. EvilGum refuses startup when the two files contain the same credential.
- `GITHUB_ALLOWED_REPOSITORIES`: JSON array of exact `owner/repository` names.
- `GITHUB_API_VERSION`: explicitly selected supported GitHub REST version.
- `GATEWAY_MEDIATION_TRUST_FILE`: public-key JSON trust file with explicit tenant scopes, as described in `PHASE11_MEDIATION_RUNBOOK.md`.
- `ADAPTER_MEDIATION_POLICY_VERSIONS_JSON`: nonempty JSON array of accepted action-policy versions.
- `ADAPTER_PROVIDER_ID`: same identity as the gateway's configured upstream URL.
- `ADAPTER_STATE_DIR`: dedicated persistent directory, not a production data directory.
- Optional paired `ADAPTER_RECEIPT_KEY_FILE` (raw 32-byte Ed25519 private key) and `ADAPTER_RECEIPT_KEY_ID`; pin its public key in the gateway's `PROVIDER_RECEIPT_KEYS_FILE`.

Configure the gateway with `MANDATORY_MEDIATION_REQUIRED=true`, a dedicated
`GATEWAY_MEDIATION_PRIVATE_KEY_FILE` and `GATEWAY_MEDIATION_KEY_ID`. The adapter
receives only the public verification key, never the gateway signing key or
delegation secret. Configure the runtime security gate, authenticated test tenant
and action policy before calling the adapter. Shared-HMAC-only configuration no
longer starts the standalone adapter factory; migrate both ends together in
staging. No production migration has been performed.

Verify allowed issue listing, an exact approved issue creation, denial without approval, denial after changing arguments, denial after revocation, and replay denial. Inspect the disposable repository to prove one issue was created and denied requests created none. Adapter receipts authenticate the adapter's observation; GitHub does not sign these receipts.

The adapter selects the read credential only for `issues.list` and the write
credential only for `issues.create`. Neither credential is accepted from the
MCP caller or returned in responses, audit events, receipts or logs.

The public GitHub transport pins resolved public IPs while retaining TLS hostname validation. It rejects redirects and private addresses. Private Kubernetes endpoints and OAuth flows require separate implementations.

Reference: https://docs.github.com/en/rest/issues/issues
