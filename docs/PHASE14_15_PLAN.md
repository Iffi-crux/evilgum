# Phases 14–15 — local implementation and acceptance

## Phase 14 / MCP-017

Create an executable eight-risk engineering model, with attacker, boundary,
control, regression references and unresolved risks for every entry. This is
EvilGum's scoped taxonomy, not an assertion that an external standard or article
has been fully implemented. The runner executes reviewed local tests and records
source/model/JUnit hashes. Missing, failed or skipped cases must fail the gate.
Add a chained scenario: untrusted transform output cannot authorize a downstream
write even when action policy and a human approval allow that exact write.

Run gate-integrity tests, the eight-risk gate and the full suite before Phase 15.
Keep classifier quality failures and external/staging gaps explicit.

## Phase 15 / CC-020

Create durable, tenant-scoped observed agent/tool/action inventory and a bounded
metadata activity timeline. Wire recording to actual validated gateway requests,
before forwarding and after response; distinguish dispatch intent from provider
completion. Aggregate observed use without raw prompts, arguments, tokens,
transcripts, provider URLs or returned content. This is observed activity, not
discovery of shadow agents or all tools installed outside EvilGum.

Expose read-only, authenticated operator inventory views with tenant identity
derived only from the signed principal, bounded keyset pagination and filters.
Add an operator-console view using text rendering. Enable through an explicit
sticky local profile; require audit and fail closed if required inventory state
cannot be recorded. Bound per-tenant retained events; exhaustion needs operator
capacity planning rather than silently dropping evidence.

Verify tenant isolation, rejected tenant selectors, empty views, concurrent
recording, restart, pagination, payload minimization, auth/scope checks, storage
and audit failure before and after dispatch, real gateway recording, and UI
rendering. Run the full suite and the Phase 14 gate again on the final source.

Staging remains skipped at the user's request. No AWS calls, EC2 operations,
production changes, KOMPLY/Academy code changes or public publication. Local
acceptance alone does not satisfy the roadmap's original staging completion gate.
