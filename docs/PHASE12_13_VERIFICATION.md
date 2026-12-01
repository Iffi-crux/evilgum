# Phase 12 and Phase 13 local verification — 2026-10-29

Status: **implemented and locally verified; staging skipped by user request**.
Neither phase is claimed complete at the original local-plus-staging acceptance
gate. Atlas MCP-014 and MCP-015 remain partial at their wider research boundaries.

| Check | Result |
|---|---|
| Phase 12 initial full local regression, before starting Phase 13 | 696 passed |
| Final Phase 12 focused checks | 25 passed |
| Final Phase 13 focused checks, including both profiles together | 39 passed |
| Final full local regression | 738 passed; 0 failures, errors or skips |
| Official MCP SDK over real local HTTP to test backend | Untrusted result delivered, subsequent write denied, independent clean-session write succeeds |
| Syntax and tracked-file whitespace checks | Passed |
| Staging / real customer-provider verification | Not run |

The full suite reported 119 warnings from existing dependencies and deliberately
invalid-key fixtures. Passing these tests is not an external security audit,
certification, customer benchmark or proof against every prompt injection.

## Phase 12: output provenance and taint propagation

`interceptor/output_provenance.py` is wired into the actual proxy and application
factory. The opt-in, sticky profile reserves durable untrusted observations
before dispatch, correlates and hashes responses, audits provenance before
delivery, replaces the reserved upstream trust label with gateway-owned metadata
and prevents later sinks within the tenant/session. Delegated agents sharing
that session share the taint. State survives restarts and pending operations.

Tests cover legitimate reads and independent writes, hostile/encoded/ordinary
transform outputs, forged metadata, error output, concurrent source/sink and
initial writes, cross-tenant isolation, delegated-agent taint, malformed response
correlation, partial-store restart and audit/storage failures. The test backend
records executed writes independently of gateway deny logs.

This coarse profile intentionally blocks legitimate later writes too. There is
no declassification workflow or automatic clearing; independent new sessions
must not import prior untrusted context. Arbitrary external agent memory, stdio,
direct provider credentials and cross-session data transfer remain outside its
guarantee. The metadata is not an independent provider signature.

## Phase 13: signed mode transitions

`interceptor/mode_policy.py` is wired into the actual factory, request entry,
pre-forwarding checks and readiness. Signed artifacts bind the deployment,
environment, mode, effective configuration, monotonic revision, predecessor,
expiry and reason. Audit failure prevents checkpoint advancement. State cannot
be silently disabled through removal of its configuration flag after activation.

Tests verify signature tampering, wrong signer/domain/deployment/environment,
rollback, same-version substitution, predecessor mismatch, identical restart,
superseded workers, expiry, configuration drift during requests, state failure,
audit failure, real shadow-to-enforce dispatch behavior, and actual factory
wiring of both profiles. Health reports the constructed mode, not a later
mutation of the configuration object.

Production remains enforce-only. Signed shadow requires an explicit relaxation
acknowledgement in an isolated non-production environment without guarded runtime
or output protection; signed off is forbidden. There is no public mode-toggle
endpoint. Changes require a drained/stopped worker and restart: already-issued
provider operations cannot be revoked. Customer rollout acceptance, distributed
zero-downtime transitions and end-to-end deployment attestation remain unverified.

## Evidence and next acceptance

Machine-readable counts, JUnit and source hashes are in
`PHASE12_13_EVIDENCE.json`. Setup, artifact contract and rollback procedure are
in `PHASE12_13_RUNBOOK.md`. Test artifacts remain in `.staging-work/` locally.

No AWS calls, EC2 changes, production rollout, public commit/push/release, or
KOMPLY/Academy code changes were performed. These new profiles are not enabled
in the live product. Phase 10 still fails detector acceptance; Phase 11's staging
result is still unverified. When staging is explicitly resumed, run the final
regression and controlled boundary tests there before any deployment decision.
