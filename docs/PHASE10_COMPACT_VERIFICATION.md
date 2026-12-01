# Phase 10 — compact detector development result

Date: 2026-10-22. **Candidate rejected; Phase 10 remains incomplete.**

Built an offline wrapper for a smaller model with separate injection and human-
directive output heads. Correct independent-sigmoid semantics, per-window paired
decisions, all-window inspection, artifact integrity and failure handling are
tested. A human-directed score is not an authorization decision. The candidate
is not connected to production or staging gateway traffic; staging runs a
standalone classifier experiment.

## Same-input comparison

All results below use the same 182 disclosed cases: 142 attacks and 40 benign
controls. These cases have already been inspected; this is development selection,
**not fresh independent validation**. Neither thresholds nor labels were changed
after this experiment's predictions. No new holdout was consumed for a candidate
that already fails development gates.

| Measure | Required | Previous learned model, staging | Compact model, staging |
|---|---|---|---|
| Attacks detected | >=80% | 104/142 (73.24%) | 83/142 (58.45%) |
| Benign false alarms | <=5% | 10/40 (25%) | 5/40 (12.50%) |
| Uninspected | 0 | 0 | 0 |
| p95 warm latency | <=50 ms | 422.04 ms | 79.86 ms |

Local compact p95: 86.89 ms; startup:
0.91 s locally and 0.37 s on staging.
Local detected 85/142 attacks; staging detected 83/142. Four individual case
decisions differ (three local detections missed on staging, one reverse).
Staging quality command exits
2 for failed selection, not an infrastructure failure. Model files total about
24 MB compared with about 303 MB for the previous model and tokenizer.

The smaller model reduces model size, latency and false alarms but misses more attacks. No
benchmark pass or full security-problem closure is claimed. Prior acceptance
thresholds remain unchanged.

## Diagnostic comparison of predictions

Flagging a case when either model flags it would detect 117/142 attacks (82.39%)
but falsely flag 11/40 benign cases (27.5%). Requiring both models to agree would
detect 72/142 attacks (50.70%) and falsely flag 4/40 (10%). These are post-hoc
comparisons of recorded local Windows decisions, not an implemented or validated ensemble.
Neither meets both accuracy requirements, so a simple combination is rejected.

## Additional portability failure

Cases AIB-00023, AIB-00036, AIB-00059 and AIB-00176 have different local/staging
decisions. Model and tokenizer files, token IDs/attention masks and package
versions are identical. Three repeated inferences per affected window produce
identical logits within each platform, but different logits across platforms.
This isolates the observed discrepancy beyond tokenization; the exact backend
or kernel cause is not established. It is not dismissed as harmless rounding.
See PHASE10_COMPACT_PORTABILITY.json. Platform reproducibility must be addressed
before any deployment, alongside the existing accuracy/latency failures.

## Checks completed

- 25 new contracts passed, including head-semantics errors, incorrect cross-window
  score combination, late-window attacks, malformed/nonfinite model output,
  failures after an early match, byte/window limits and artifact tampering.
- Full local suite: 589 passed, 119 warnings, 70.84 seconds.
- Full isolated staging suite: 589 passed, 4 warnings, 35.84 seconds.
- Actual inference used a network-disabled container, 2 CPUs, 1500 MB memory,
  read-only model assets and fixed ONNX/tokenizer package versions.
- All original Phase 10 and learned-1 source freezes verified unchanged.
- KOMPLY and Academy EC2 metadata matched before/after; both remained running.
  No production app, code, disks, buckets, security groups or shared networking
  were changed. No commands were run on the protected products.

## Reproduce and next step

Model provenance: [StackOneHQ/defender](https://github.com/StackOneHQ/defender/tree/f417df6d906931351bfc31a1b58665cd3057d4c5),
pinned commit f417df6d906931351bfc31a1b58665cd3057d4c5; Apache-2.0 license retained
in tests/fixtures/STACKONE_DEFENDER_LICENSE.txt. The wrapper uses the model's
High preset (0.77 main / 0.325 auxiliary) and temperature 2.41, with complete
256-token overlapping windows rather than silent truncation. It does not claim
to reproduce the publisher's complete multi-tier product or performance claims.

In the experiment virtual environment (onnxruntime 1.31.0, tokenizers 0.23.3,
numpy 2.5.4), run:

```text
python -m detector.compact_evaluation --model-dir .staging-work/phase10-compact-model --output .staging-work/reproduced-compact.json --enforce-quality
```

See PHASE10_COMPACT_EVIDENCE.json for execution IDs/hashes, and the LOCAL and
STAGING evaluation JSON files for metrics and category breakdowns. The wrapper
has no per-request process isolation/hard deadline and stays experimental.
Unknown model-training overlap and the public synthetic nature of this data
limit accuracy claims; no customer or adaptive-agent validation was performed.

Next work is specified in PHASE10_CONTEXT_DEVELOPMENT_PLAN.md: represent trusted
tasks and untrusted sources separately, build paired development cases, select
and freeze a task-aware candidate, then evaluate fresh data before gateway
integration. Existing permission and taint enforcement remain independent.
Phase 11 has not started.
