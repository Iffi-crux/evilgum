# Phase 27 local verification — 7 November 2026

Command prefix: `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase27_revocation.py --tb=short | 12 passed, 1 warning, 1.89s |

Command exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- `interceptor/revocation.py::RevocationCoordinator` manages durable SQLite WAL
  state and coordinates unified emergency revocation across `tenant`, `agent`,
  `session`, and `tool` coordinates.
- Identity lifecycle propagation: revoking an agent offboards the identity in
  `IdentityRegistry`, setting `disabled=1` and advancing `token_not_before`.
  Tenant revocation disables all tenant agents.
- Delegation lineage propagation: revoking an agent advances `subject_revoked_at`;
  revoking a session sets `session_revoked` so any delegation chain bound to
  that session fails verification; tenant revocation rejects tenant tokens.
- Approval store propagation: records emergency revocations so one-time
  approvals cannot be consumed or recovered post-revocation.
- Fleet epoch propagation: advances distributed monotonic fleet epoch counter
  for each revoked subject.
- Downstream adapter subscriber: `RevocationSubscriber.on_revocation` synchronizes
  immediate cache purging of credentials and provider tokens in adapters.
- Core Acceptance Test (`test_multi_grant_agent_revocation_last_possible_action`):
  an agent holding simultaneous active gateway session, delegation token,
  pending approval grant, and adapter-cached credential was revoked; measured
  permitted actions post-revocation was exactly 0 across all pathways.
- Runtime security boundary: `RuntimeSecurity.before_dispatch` checks
  revocation before authorizing intents, failing closed with `emergency revocation active`.

## Incomplete acceptance gates

External cloud credential revocation (e.g., active third-party OAuth access
tokens, direct GitHub App installation tokens, or cloud IAM roles minted outside
the gateway) requires external IdP/provider APIs and webhook callbacks.
Isolated Linux staging and persistent fleet synchronization remain pending.
BTS-001 is partial for external cloud identity minting. Earlier acceptance
gaps (including Phase 10 detector quality) remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.

