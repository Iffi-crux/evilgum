# Phase 16 / LC-004 — separate workload privileges

Implement an optional, sticky workload profile at the real gateway boundary.
Each tenant/workload has a distinct JWT subject, role, credential epoch and
exact tool/action/resource grants. Trusted signed workload claims must match
the configured binding; caller headers, arguments and generic role claims
cannot select privileges. Existing RBAC, action policy, approvals and delegation
remain additional restrictions.

Use short-lived IdP tokens, durable monotonic policy revisions and per-subject
epoch tombstones. Changing grants/role/workload, or reintroducing a removed
subject, requires a higher epoch so old tokens cannot acquire new rights.
Enforce at entry, tool authorization, discovery filtering and immediately
before dispatch. Keep machine workloads out of the operator admin plane.
Require enforce mode and audit; integrate the profile into signed mode digests.

Acceptance: local plan/code/test/review allow/deny matrix; exact resources;
same-name tenant isolation; forged/missing/old/long-lived tokens; restart,
rollback, re-enrollment, store/audit failure, in-flight policy/offboarding
changes; runtime delegation cannot broaden grants; actual factory and an
official MCP SDK workflow over loopback HTTP. Verify direct/replayed calls
against the existing mandatory-mediation adapter. Run the complete regression
suite and Phase 14 risk gate.

Limits: JWTs are bearer credentials, not hardware/process attestation. This
does not create an OS/container sandbox, prevent theft of another workload's
token, install a real LangGraph orchestration boundary, or restrict a provider
that remains directly reachable with separate credentials. Deployment must
isolate credentials and enforce the existing mandatory-mediation boundary.
Staging remains skipped by owner instruction; no cloud or other-product work.
