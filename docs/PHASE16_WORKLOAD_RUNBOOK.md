# Phase 16 — separate workload identities and privileges

Implemented locally in the EvilGum gateway. Staging is skipped by owner
instruction; no EC2, production, KOMPLY or Academy changes are part of this work.

## What is enforced

An explicitly configured workload profile binds a tenant and JWT subject to
one workload ID, descriptive role, credential epoch and exact grants. Planning,
coding, testing and review workloads use different subjects/tokens. The same
subject cannot be assigned to two workloads within one tenant. The same name
in another tenant is independent.

The existing IdP signature, issuer, audience, expiry and identity lifecycle
checks still apply. The gateway additionally requires signed claims:

- `eg_workload`: exact configured workload ID.
- `eg_workload_epoch`: positive integer matching the configured credential epoch.
- `sub` and tenant: the configured tenant-scoped subject.
- `iat` and `exp`: integer timestamps with a positive lifetime no greater than
  the policy limit, which is bounded to 1–3600 seconds.
- `jti` and `sid`: nonempty bounded strings identifying the token and session.

The trusted IdP/orchestrator issues these claims. The gateway does not create
production identity tokens or trust a caller-selected role header, argument or
generic `roles` claim. Role is a descriptive server-side label; authority comes
from exact grants. Keep a separate human/operator subject. Workload identities,
including removed subjects retained as tombstones, cannot use admin routes even
with an admin-scoped token.

The profile is checked at authentication (including discovery and handshake),
before tool authorization, and again immediately before forwarding after async
checks. The final check includes token expiry and identity offboarding. Valid
tool discovery is filtered by both existing RBAC and workload tool grants.
Authenticated action denials are JSON-RPC errors, preserving the MCP client's
session; invalid workload credentials get 401/403. Required storage/audit
failure blocks execution. Multi-request batches are rejected.

Exact grants intersect with existing action policy and RBAC. Approvals,
delegations, taint, schema and transport checks still apply; an approval or
delegation cannot broaden the workload's own permissions. Resource comparisons
are exact; wildcards and ambiguous/duplicate bindings are rejected.

## Local configuration

Use an isolated test volume and trusted configuration files:

```text
WORKLOAD_POLICY_REQUIRED=true
WORKLOAD_POLICY_PATH=/run/config/workloads.json
ACTION_POLICY_REQUIRED=true
ACTION_POLICY_PATH=/run/config/actions.json
```

Enable enforce mode and required audit. These options are off by default and
have not been enabled on a deployed server. The factory stores activation and
credential-epoch history in `EVILGUM_DATA_DIR/security.db`. Preserve this file
and existing audit/security state during backup or migration.

Example policy shape (illustrative identifiers and tool only):

```json
{
  "schema": 1,
  "revision": 1,
  "max_token_lifetime_seconds": 900,
  "workloads": [
    {
      "tenant": "example-team",
      "agent": "planner-agent",
      "workload": "planning-job",
      "role": "planner",
      "epoch": 1,
      "grants": [
        {
          "tool": "read_file",
          "action": "files.read",
          "resources": {"workspace": "project-a"}
        }
      ]
    }
  ]
}
```

Configure the real action-policy binding to extract the exact workspace from
tool arguments and resolve `files.read`; configure coarse RBAC for the same
tenant/subject. Each additional workload needs its own subject and grants.
This example is not a ready-to-use LangGraph or filesystem adapter: the real
tool must enforce the meaning of its resource coordinates.

The manifest is local trusted operator configuration. With the Phase 13 signed
mode profile enabled, its full canonical content is part of the signed
configuration digest; install a new signed mode revision for every change.
The workload profile alone is not a separately signed distribution mechanism.

## Updating or revoking a workload

1. Drain the isolated worker before a policy rollout.
2. Increase the workload policy's global `revision`. An old revision, or
   different content at an existing revision, is rejected. Identical content
   at the same revision may restart.
3. Increase a subject's `epoch` whenever its role, workload ID, grants or
   identity binding changes. Changing the global token-lifetime limit requires
   higher epochs for every retained workload. A removed subject must also get
   a higher epoch when re-enrolled; durable tombstones prevent reuse.
4. Have the trusted IdP issue fresh tokens with the new epoch and appropriate
   lifetime. Old tokens do not inherit expanded grants.
5. If signed mode policy is active, generate a higher signed mode revision
   matching the final configuration. Restart and check readiness, an allowed
   action and a forbidden action.

Removing a binding invalidates that subject for the new profile. A worker still
holding the old policy fails against the updated durable checkpoint. Emergency
offboarding remains available through the existing separate operator identity;
requests already sent to providers cannot be recalled.

Activation is sticky: after it is stored, omitting/disabling the feature refuses
startup. Missing/partial state fails closed. Do not clear `security.db` or
restore an old checkpoint as a rollback shortcut. Roll back desired permissions
with a newer policy revision and appropriate new credential epochs.

## Evidence and limits

The test suite runs the complete plan/code/test/review permission matrix, exact
resource and tenant boundaries, malformed/forged/expired tokens, role-label
spoofing, administrative separation, restart/rollback/re-enrollment, policy
drift, disk/audit failure and final-dispatch offboarding/expiry checks. A real
loopback HTTP session with the official MCP SDK verifies role-filtered
discovery, allowed calls, denied cross-role calls and continued session use.

A second integration traverses the gateway, mandatory-mediation GitHub adapter,
synthetic provider and signed receipt verification. The authorized code
workload creates one synthetic effect; the planning workload cannot write.
Direct calls without a gateway proof and replay of the consumed proof produce
no additional effect. The adapter uses its existing separate provider
read/write credentials. This is not a real GitHub account test.

Bearer tokens are not hardware or process attestation. The profile does not
prevent a compromised workload from using another workload's stolen token.
Isolate each agent's identity credential and restrict its token issuer. It also
does not sandbox local shell/OS execution, implement LangGraph orchestration,
discover bypass routes or remove direct provider credentials. Provider network
and credential isolation plus the existing mandatory-mediation adapter are
required to prevent direct bypass at a deployment boundary.

No throughput, multi-node, cloud TLS, real customer or enterprise certification
claim is made. Staging remains outstanding; Phase 10's detector-quality gate
still fails and Phase 11 staging remains unverified.
