# Phase 24 — signed remote-only project MCP admission

## Implemented boundary

An optional production startup gate validates a project configuration before
opening gateway dependencies. It never executes commands or installs packages.
The selected server URL must exactly match the existing operator-configured
gateway upstream; the repository cannot redirect the gateway.

Accepted config shape (all unknown fields rejected):

```json
{"workspace":"acme/repo","mcpServers":{"reviewed":{"type":"streamable-http","url":"https://adapter.example.test/mcp"}}}
```

All servers must be reviewed remote HTTP endpoints. Commands, args, env, headers,
shells, installation hooks and stdio are unsupported even in signed files. URLs
must be credential-free HTTPS without query or fragment and exactly match the
operator allowlist. JSON duplicate keys and files over 64 KiB are rejected.

Manifest fields use the existing signed supply-chain format: server_id is
`evilgum-project:` plus SHA-256 of the exact workspace UTF-8 bytes; version is a
positive integer; artifact_sha256 hashes the exact config file bytes; signer
identifies the pinned key. Signature is base64 Ed25519 over the existing
`supply_chain.canonical(manifest)` bytes. The persistent checkpoint rejects
downgrades and same-revision substitutions. Invalid configs do not advance it.

## Explicit operator configuration

Set PROJECT_CONFIG_REQUIRED=true and all of:

- PROJECT_CONFIG_PATH: reviewed project JSON.
- PROJECT_CONFIG_MANIFEST: signed manifest JSON.
- PROJECT_CONFIG_SIGNATURE: detached base64 signature file.
- PROJECT_CONFIG_TRUST: JSON mapping signer names to base64 raw Ed25519 public keys.
- PROJECT_CONFIG_WORKSPACE: expected workspace identifier.
- PROJECT_CONFIG_SERVER: selected server name.
- PROJECT_CONFIG_ALLOWED_URLS: JSON array of exact operator-reviewed URLs.

Trust keys, expected workspace and allowlist must come from trusted deployment
configuration, not repository-supplied environment files. State lives in
EVILGUM_DATA_DIR/project-trust.db. Preserve it across restarts. No actual deployment
environment was changed by this work.

## Limits and acceptance gates

This is EvilGum's remote-only startup admission profile, not universal parsing of
Cursor/Claude/n8n config formats and not protection for local processes launched
outside EvilGum. It does not verify DNS/endpoint ownership; existing transport
controls remain necessary. URL allowlisting is not a general SSRF guarantee.

The running gateway retains its configured upstream; no hot reload is added.
Expiry, repository change detection and persistent trust lifecycle are Phase 25
work. Removing all gate settings currently restores the opt-out legacy behavior;
operator environment tampering is not prevented. Missing checkpoint recovery,
real repository/client integration, startup deployment rehearsal and staging
TLS/storage verification remain pending. Broad NSEC-005 is partial.

No cloud, KOMPLY, Academy, production, commit/push or public release changes.
