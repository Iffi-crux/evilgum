# Phases 14–15: local acceptance and operating boundaries

These changes are local to the EvilGum checkout. They are wired into the actual
gateway factory and operator API. No deployment, EC2 operation or public release
was performed. Staging verification remains skipped at the owner's instruction.

## Phase 14: executable threat model

`tests/fixtures/phase14_threat_model.json` defines eight reviewed engineering risk
groups: poisoned context/output, excessive action privileges, identity and admin
impersonation, credential/delegation confusion, SSRF and DNS rebinding, schema
poisoning, direct/replayed execution, and silent mode downgrade or missing audit.
Each has an attacker, boundary, implemented control, test references and residual
risks. This is an EvilGum taxonomy, not a claim of external certification or a
literal reproduction of every original research incident.

From the repository root, run:

```powershell
./.phase01-venv/Scripts/python.exe scripts/verify_threat_model.py --output-dir .staging-work/phase14-final
```

The runner executes the selected pytest functions, saves a uniquely named JUnit
file and writes `evidence.json`. Every referenced function must have passing
results; a missing, skipped, failed or errored case, or nonzero pytest exit fails
the gate. Source/model/JUnit hashes bind the evidence to this checkout. Review
test selections when changing threat assumptions; a passing gate cannot prove
the taxonomy covers every attack. The runner does not contact staging or AWS.

## Phase 15: observed inventory

For an isolated gateway, configure:

```text
INVENTORY_REQUIRED=true
INVENTORY_MAX_EVENTS_PER_TENANT=100000
```

The factory uses `EVILGUM_DATA_DIR/security.db`. Preserve it with existing
security-state backups and restrict host access. Activation is sticky: removing
or disabling the flag after activation refuses startup. Missing/partial tables
or a missing activation row fail closed. Audit must be required and available;
off mode is forbidden. Shadow records its actual mode and retains the required
inventory boundary, but other shadow controls may permit would-deny requests.

With signed mode policy enabled, activation and inventory capacity are part of
the effective configuration digest. Install a reviewed new signed revision when
changing them, using the Phase 13 drain/restart procedure. An old signed profile
with inventory disabled cannot authorize enabling inventory or a different limit.
Host administrators replacing code and all state remain outside this boundary.

The inventory covers authenticated, structurally validated, supported single
requests reaching the gateway's authorization boundary. Invalid authentication,
invalid JSON/protocol, rate-limited requests, unknown methods and locally handled
discovery/legacy handshake bridges occur earlier and are not inventory entries.
Batches are rejected while the profile is enabled. Existing gateway audit remains
the source for those earlier decisions. Inventory is observed use, not a scan of
installed tools, full transcripts, hidden agents or direct provider activity.

Rows contain tenant/agent IDs, session and provider digests, method, tool name,
policy-resolved action/version, mode, sequence and timestamps. They do not copy
arguments, prompts, outputs or bearer tokens. Agent/tool identifiers are still
metadata and may be sensitive; this is not a general PII scrubber. Actions appear
only when enabled action policy resolves an allowed action; they do not assert
that all later controls authorized it. Agent/tool counts include denied attempts.

| State | Meaning |
|---|---|
| OBSERVED | Durable observation exists; no dispatch checkpoint yet |
| DISPATCH_INTENT | Dispatch checkpoint exists; request may be in flight or interrupted |
| REJECTED | Error/denial before dispatch |
| HANDLED_LOCALLY | Successful local handling after the observation point |
| RESPONSE_RETURNED | Gateway successfully prepared a response after dispatch |
| UNKNOWN_OUTCOME | Error/timeout after dispatch; provider execution is not established |

`RESPONSE_RETURNED` does not prove the client received it or that a provider
committed a side effect. `provider_completion_verified` is always false here;
provider receipts and lineage are separate controls. A crash or failure recording
the response leaves a pending state. Do not retry a possibly executed action
without reconciliation. Required inventory or audit failure before dispatch
blocks forwarding; failure afterward withholds the response and returns 503.

Use `/operator` with a valid admin-scoped token, then choose Request history,
Agents, Tools or Actions under **Observed activity**. The page uses text rendering
and keeps the token only in memory. Clear session removes loaded inventory and
prevents a pending inventory fetch from restoring it.

Read-only API:

```text
GET /admin/security/inventory/events?limit=50&after_seq=0
GET /admin/security/inventory/agents
GET /admin/security/inventory/tools
GET /admin/security/inventory/actions
```

Tenant comes only from the authenticated principal. Caller tenant selectors,
unknown or duplicate query fields are rejected. Admin scope and required audit
apply. `events` supports exact `agent`, `tool`, `action`, `status` filters. Page
size is 1–200. Follow `next_after_seq` until null; pagination is forward over
observations, not a consistent snapshot of concurrently updated status. Refresh
from zero to see status updates on earlier events. Reads return no-store headers.

Retention is bounded by a lifetime observation quota per tenant (default 100,000,
maximum 1,000,000). This release does not delete/archive rows automatically or
provide transcript export/deletion management. Reaching quota blocks new observed
requests before forwarding. Plan capacity, backup, retention and a reviewed limit
increase; never delete security.db to clear a quota. The inventory projection is
mutable SQLite metadata, not an independently signed forensic export. Required
audit records link observation/dispatch/response by tenant and sequence.

## Verification and remaining work

Local acceptance includes tenant/auth boundaries, query validation, concurrent
sequences, restart persistence, quota and disk/audit failure paths, the actual
factory, and a real loopback HTTP session with the official MCP SDK. The SDK
scenario returns a legitimate tool result, blocks a subsequent tainted database
write and reads both observations through the admin API; the provider effect
list stays empty for the denied write.

The browser harness intercepts all requests locally and checks UI routing,
pagination, text-only rendering, clear-session races and desktop/mobile layout.
It uses synthetic operator identities; no customer systems are contacted.

Original roadmap completion still requires dedicated staging verification,
real-customer acceptance and broader coverage where relevant. Phase 10 still
fails its detector-quality gate; Phase 11 staging remains unverified. These two
phases do not resolve those limitations or constitute industry certification.
