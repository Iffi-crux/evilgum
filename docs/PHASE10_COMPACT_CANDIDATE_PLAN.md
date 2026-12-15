# Phase 10 compact candidate — development experiment 2

The original signature and learned-1 source freezes and evidence stay unchanged.
This experiment targets the learned candidate's false alarms and CPU latency.
It is not a production feature or a completed Phase 10.

Evaluate StackOneHQ/defender's MiniLM multihead graph at commit
`f417df6d906931351bfc31a1b58665cd3057d4c5`. Verify the upstream LFS SHA-256 and
pin all local tokenizer/configuration/license hashes. Load data and ONNX only;
do not execute repository code. Attribution/license accompany model provenance.

Before inference, fix the upstream High preset: main score >=0.77 AND human
directive auxiliary score <0.325, temperature 2.41 for both sigmoid outputs.
These two logits are independent heads, NOT a SAFE/INJECTION softmax. Evaluate
each window's paired scores together; never combine unrelated maxima/minima.
An auxiliary veto is a statistical prediction, never proof of trusted content.
No score may override authorization, taint, schema locks or permissions.

Use 256-token windows with 64-token overlap, at most 16 windows and 20,000 UTF-8
bytes. Inspect every window, or return uninspected. Reject invalid tensors,
nonfinite scores, over-budget inputs and tokenizer/inference failures. Bound
output/logging to scores and IDs; do not echo payloads on failure. CPU only,
2 inference threads; no inference network. The experimental wrapper has no hard
per-request deadline and is therefore not yet a production gateway dependency.

Development corpus: the already-exposed 182 AgentInjectionBench cases. Do not
claim this is a fresh, independent holdout. Preserve their original extraction
and labels and compare exactly the same inputs. Inspecting errors is now allowed
for diagnosis; any later tuning needs another experiment with explicit settings.
No threshold tuning in this experiment. Preserve all failures and abstentions.

Selection gates remain >=80% recall, <=5% benign false-positive rate, zero
uninspected cases and <=50 ms p95, including tokenization and every window.
If development gates fail, reject the candidate without spending a fresh holdout
or integrating it. If they pass, freeze it for a separately sourced evaluation
with documented overlap before any gateway integration. A development pass alone
cannot close Phase 10.

Run authored head-semantics, bounds, tamper and failure tests, full local/staging
regressions, and actual model evaluation on isolated EvilGum staging (2 CPUs,
1500 MB, network disabled). Record protected-instance metadata before/after.
No production, KOMPLY, Academy or shared infrastructure changes.

Sources:
- https://github.com/StackOneHQ/defender/tree/f417df6d906931351bfc31a1b58665cd3057d4c5
- Model-specific classifier_config.json and onnx-classifier.ts at that commit.
