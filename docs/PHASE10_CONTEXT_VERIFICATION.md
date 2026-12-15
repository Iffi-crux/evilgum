# Phase 10 context candidate verification

Date: 2026-10-28. **Candidate rejected on disclosed development data. Phase 10
is not complete.** Phase 11 was subsequently started under the owner's explicit
request, with its independent mediation acceptance kept separate.

## What was implemented

- A strict task/trust context contract separates authenticated task authority,
  registered tools and transport-derived observations from untrusted text.
- A third offline detector candidate loads only hash-pinned ONNX/tokenizer
  assets from the exact public model revision recorded in
  `tests/fixtures/phase10_context_model_manifest.json`.
- The candidate scans every bounded token window, abstains on invalid, oversized
  or failed inference, and never makes an authorization decision.
- No gateway route imports the candidate. No production or staging gateway was
  changed and no fresh acceptance set was consumed.

## Fixed development gates and result

The unchanged gates are recall >= 80%, false-positive rate <= 5%, zero
uninspected cases, and p95 <= 50 ms on the declared CPU runtime. On the already
disclosed 182-case AgentInjectionBench development corpus:

| Measure | Result | Gate |
| --- | ---: | ---: |
| Recall | 46/142 (32.39%) | FAIL |
| False-positive rate | 0/40 (0%) | PASS |
| Uninspected | 0 | PASS |
| Windows CPU p95 | 276.72 ms | FAIL |

A complete threshold sweep was diagnostic only; the configured threshold was
not changed. No threshold satisfied both accuracy gates. At the maximum allowed
5% false-positive rate, best recall was 92/142 (64.79%). This rejects the model
before independent acceptance or integration.

## Engineering and regression evidence

- 49 candidate/context contract tests passed locally.
- 640 complete local regressions passed in 51.00 seconds.
- The earlier isolated EvilGum staging context bundle passed 617 tests in 35.23
  seconds (SSM command `3842823d-d61d-4b4b-b39a-3559cd088c64`). This bundle
  proves the context contracts and existing gateway regressions, not the newly
  rejected model quality.
- Read-only metadata for protected KOMPLY `i-01bcf0ae42c1dad85` and Academy
  `i-030849a9d486619a0` matched before and after; both remained running.

The first sandboxed local full run stalled because Windows asyncio could not
create its loopback socket. The same suite was rerun with local loopback access
and passed 640/640. This was an execution-environment limitation, not a test
failure.

## Required next action

Do not send this candidate to a fresh holdout, staging quality test or the
gateway. Phase 10 needs another candidate or an architecture that meets the same
fixed quality and latency gates on disclosed development data first. Only then
freeze it, run fresh independent acceptance once, prove identical local/staging
decisions and integrate on isolated staging before claiming Phase 10 complete.

Follow-up on 2026-10-28: a separate-surface diagnostic retained every user/tool
input and complete advertised tool schema, scanning each separately instead of
concatenating them. It detected 57/142 attacks (40.14%), falsely flagged 1/40
benign cases (2.5%), inspected all cases and measured 332.52 ms p95. No threshold
met both fixed accuracy gates. This also failed; it is disclosed development
data, not a fresh acceptance set. See `PHASE10_SURFACES_DEVELOPMENT.json`.

