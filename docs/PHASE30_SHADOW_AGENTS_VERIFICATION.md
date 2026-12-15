# Phase 30 local verification — 7 November 2026

Command prefix: `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase30_shadow_agents.py --tb=short | 7 passed, 1 warning, 0.68s |
| tests/test_phase27_revocation.py tests/test_phase28_independent_effects.py tests/test_phase29_adversarial_eval.py tests/test_phase30_shadow_agents.py --tb=short | 37 passed, 1 warning, 3.85s |

Both commands exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- `interceptor/shadow_inventory.py::ShadowAgentDetector` compares downstream provider
  audit logs against `IdentityRegistry`, `CoverageLedger`, and `ActionPolicyEngine`.
- Shadow Agent discovery: downstream activity by identities absent from `IdentityRegistry`
  generates a `SHADOW_AGENT` alert (severity `CRITICAL`).
- Unmediated Bypass discovery: registered agents invoking provider actions without a
  matching intent in `CoverageLedger` trigger `UNMEDIATED_BYPASS` alerts (severity `CRITICAL`).
- Untracked Tool discovery: agent tool invocations outside the gateway's configured
  `ActionPolicyEngine` bindings generate `UNTRACKED_TOOL` alerts (severity `WARNING`).
- Legitimate mediated verification: events possessing valid gateway intent markers
  are confirmed as `verified_mediated` with zero spurious alerts.
- Multi-tenant isolation: discovery alerts and queries are strictly segregated by tenant.
- Durable persistence: shadow alerts persist in SQLite with WAL mode across reloads.

## Incomplete acceptance gates

Evaluations use structured provider event batches rather than live continuous
cloud log streams (e.g., enterprise AWS CloudTrail, GitHub Audit Log API, or Kafka).
Dedicated Linux staging verification remains pending; ASK-012 is partial for
unconfigured live log sources. Earlier acceptance gaps (including Phase 10
detector quality) remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.

