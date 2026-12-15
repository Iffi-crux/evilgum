# Mandatory mediation profile (local/staging)

Generate a dedicated Ed25519 key using approved secret provisioning. Never reuse
the receipt key or delegation secret. Keep the raw 32-byte private key on the
gateway only; distribute its public key to adapters as a base64 value.

Gateway configuration, in addition to the existing enabled action policy,
runtime security and required durable audit:

```
RUNTIME_SECURITY_ENABLED=true
MANDATORY_MEDIATION_REQUIRED=true
GATEWAY_MEDIATION_PRIVATE_KEY_FILE=/run/secrets/gateway-mediation-key
GATEWAY_MEDIATION_KEY_ID=gateway-1
```

Adapter configuration:

```
GATEWAY_MEDIATION_TRUST_FILE=/run/config/gateway-public-trust.json
ADAPTER_MEDIATION_POLICY_VERSIONS_JSON=["github-v1"]
ADAPTER_PROVIDER_ID=https://adapter.example/mcp
ADAPTER_STATE_DIR=/var/lib/evilgum-adapter
```

The provider ID must exactly match the gateway's configured upstream URL, and
the policy version must match the gateway action policy. Preserve the adapter
state directory across restarts. Missing or corrupt replay state must be
investigated; never reset it to retry an uncertain write.

Public trust file shape (replace the placeholder with a genuine public key):

```json
{"version":1,"keys":{"gateway-1":{"public_key":"BASE64_PUBLIC_KEY","tenants":["acme"]}}}
```

The existing `GITHUB_READ_TOKEN_FILE`, `GITHUB_WRITE_TOKEN_FILE`, explicit
repository allowlist and API version remain required. Tokens must be distinct
and restricted at the provider. The standalone adapter factory rejects the old
shared-secret-only configuration. Upgrade gateway and adapter configuration
together in staging before any separately authorized production rollout.

Rotate keys by adding a new public key with explicit tenant scopes, switching
the gateway signer, then removing the old public key after outstanding proofs
expire. Trust and accepted policy configuration is loaded at startup.

No changes are applied to any deployed system by this document.
