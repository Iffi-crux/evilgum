# Phase 31 local verification — 7 November 2026

Command prefix: `.phase01-venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase31_bypass_guard.py --tb=short | 7 passed, 1 warning, 0.48s |
| tests/test_phase27_revocation.py tests/test_phase28_independent_effects.py tests/test_phase29_adversarial_eval.py tests/test_phase30_shadow_agents.py tests/test_phase31_bypass_guard.py --tb=short | 44 passed, 1 warning, 4.39s |

Both commands exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- `interceptor/bypass_guard.py::DirectKeyScanner` inspects inbound tool calls and
  payloads for raw developer credentials (GitHub PATs, AWS Access Keys, OpenAI keys),
  raising `DirectKeyProhibitedError` and aborting requests before dispatch.
- `interceptor/bypass_guard.py::AdapterCredentialStore` encapsulates downstream
  credentials exclusively inside adapter memory, scoping credentials by exact action
  and redacting values from representations and logs.
- `interceptor/bypass_guard.py::BypassEnforcer` mandates signed gateway attestation
  for all downstream adapter executions:
  - direct calls lacking attestations return 403, record `BYPASSED` in `CoverageLedger`,
    and generate `gateway_bypass_attempt` critical audit alerts;
  - invalid or replayed attestations fail closed with `INVALID_ATTESTATION`;
  - valid signed gateway flows pass cleanly and record `PROTECTED` status.
- RuntimeSecurity boundary integration: `before_dispatch` evaluates direct key
  prohibition before action authorization and intent reservation.
- Multi-tenant isolation: attestations bound to `tenant-a` fail closed when presented
  for `tenant-b`.

## Incomplete acceptance gates

Network-level firewall containment (e.g., enterprise egress filtering, VPC network
access control lists, and proxy-only outbound routing rules) preventing arbitrary
developer workstations from reaching public provider endpoints remains an infrastructure
deployment dependency. Dedicated Linux staging verification remains pending; ASK-019
is partial for external network routes. Earlier acceptance gaps (including Phase 10
detector quality) remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.

