# Phases 12 and 13 — local rollout and verification

These are optional profiles wired into `build_production_app`, not standalone
demo-only helpers. They have not been enabled in any deployed environment.
Keep the existing production enforcement, identity, audit, TLS, schema and
single-worker requirements. Do not use a production workload for shadow tests.

## Phase 12: tool-output provenance and conservative sink blocking

Set `OUTPUT_PROVENANCE_REQUIRED=true` before starting an isolated gateway.
The profile requires enforce mode, required audit and default denial of
unclassified sinks. The factory stores its activation, observations and session
taint in `EVILGUM_DATA_DIR/security.db`. Back up this database with existing
security state; do not delete it to clear a denial. After activation, omitting
or disabling the flag refuses startup. Incomplete output tables also refuse
startup; request-time storage failure refuses forwarding or output delivery.

Every single tool call reserves a PENDING observation before forwarding. An
existing observation in the same tenant and trusted session prevents a sink
call, including calls by a different delegated agent in that session. Pending
requests, errors, timeouts and restart do not clear this state. Results from
nominal transforms are also untrusted. Caller/tool annotations never grant
authority. Multi-call batches are rejected in this profile.

The gateway validates response correlation and records its digest before
releasing the response. Successful result objects receive gateway-owned
`_meta["io.faseel.evilgum/output-provenance"]` containing the observation ID,
untrusted classification and digest. The digest covers the upstream JSON-RPC
object before redaction; it is not a digest of the final displayed result or a
provider signature. Tamper-evident audit events link the observation to the
authenticated principal and call. The database stores hashes/coordinates, not
raw output. Public provenance metadata alone is not independently signed proof.

This is deliberately conservative: an ordinary calculation result also stops
a later sink in that session. Read/transform work can continue. An independent
trusted session can perform an authorized initial write. Do not carry previous
untrusted context into a fresh session to bypass the restriction. This release
has no declassification workflow. It does not follow data across different
sessions, arbitrary external agents, stdio tools or direct provider credentials.
Tool discovery continues to use the existing schema-lock controls.

## Phase 13: signed mode policy

Use a dedicated offline Ed25519 release signing key. The gateway receives only
its public key; private signing material must not be in the app image or repo.
Set these variables together:

```text
MODE_POLICY_REQUIRED=true
MODE_POLICY_PATH=/run/config/mode-policy.json
MODE_POLICY_TRUST_FILE=/run/config/mode-trust.json
MODE_POLICY_DEPLOYMENT=your-isolated-deployment-id
```

Trust-file format is `{"release-key-id":"BASE64_RAW_32_BYTE_PUBLIC_KEY"}`.
The signed artifact contains `policy` and base64 `signature`. Required policy
fields are:

```json
{
  "schema": 1,
  "revision": 1,
  "deployment": "your-isolated-deployment-id",
  "environment": "staging",
  "mode": "enforce",
  "configuration_sha256": "SHA256_OF_EXACT_EFFECTIVE_CONFIGURATION",
  "previous_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "expires_at": 0,
  "reason": "Reviewed rollout reason",
  "allow_relaxation": false,
  "signer": "release-key-id"
}
```

The example is intentionally non-runnable: replace the configuration digest and
zero expiry with reviewed values. The release process uses
`interceptor.mode_policy.effective_digest(cfg, deps)` on the exact final gateway
configuration, action rules and runtime/output-profile presence. Use the same
factory-derived configuration; it forces required audit and sets legacy RPC
according to environment. Hash values are safe to retain; do not export the
underlying configuration, which can include credentials. Configuration file
paths are bound as values, not an attestation of every file's bytes.

Sign `DOMAIN + canonical(policy)` using `interceptor.mode_policy`'s exported
constants/functions, then base64-encode the signature. Signature and hash use
canonical JSON, not arbitrary pretty-printed file bytes. The factory integration
test demonstrates the exact artifact contract with temporary test keys.

For each transition:

1. Drain and stop the isolated worker. Do not change modes under live requests.
2. Produce a higher signed revision with the active policy digest as
   `previous_sha256`, the exact target configuration digest, a reason and future
   integer UTC expiry. The initial predecessor is 64 zeros. A rollback of code
   or configuration still needs a **new higher signed revision**.
3. Install the artifact and its corresponding configuration together. Restart
   the gateway with preserved security.db and audit log. Verify readiness and
   the `mode_transition_authorized` audit event. That event proves authorization;
   the durable checkpoint and readiness prove the activated revision.
4. Run a legitimate request and a forbidden request through the gateway. An
   obsolete worker becomes unready and rejects dispatch after the checkpoint
   advances. Already dispatched side effects cannot be revoked by this check.

Identical signed artifacts can restart at the same revision; a different body
at that revision is rejected. Older revisions, wrong predecessors, signatures,
deployment IDs, environments or configuration hashes are rejected. Every request
checks expiry/configuration/checkpoint at entry and again before forwarding.
Failure never automatically changes mode. Required audit also applies to
would-deny decisions in signed shadow mode.

Signed `shadow` requires an explicit `allow_relaxation=true`, non-production
environment, and no guarded runtime or output-provenance profile. Production
remains enforce-only; signed `off` is forbidden. There is no public mode-toggle
endpoint. Activation is sticky in security.db and cannot be disabled by removing
the environment flag. Keep the state and trusted release keys protected: this
does not defend against a host administrator replacing code and all local state.

## Verification and remaining acceptance

Local tests include the actual factory wiring and an official MCP SDK session
over real loopback HTTP to a test backend. They prove a returned tool result,
blocked subsequent database write, and successful independent clean-session
write. Separate tests cover signed shadow-to-enforce transitions and failure
paths. Local HTTP is not evidence of staging TLS, real customer-agent adoption,
or customer latency/false-positive acceptance.

Staging checks remain skipped by the owner's explicit instruction. No EC2 calls,
production deployment, public release or KOMPLY/Academy changes belong to this
work. Phase 10 still fails its detection quality gate; these controls do not
change that result. The Atlas records remain partial at their broader boundaries.
