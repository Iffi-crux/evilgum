# Phase 10 follow-up — learned detector evaluation

Date: 2026-10-22. **Experiment finished; candidate rejected. Phase 10's detection
quality acceptance is still incomplete. Phase 11 has not started.**

Implemented an offline ONNX classifier wrapper with hash-verified model assets,
fixed probability threshold, bounded overlapping token windows, no silent tail
truncation, and explicit uninspected results on invalid input or inference errors.
The gateway's production detector and original Phase 10 frozen evidence are
unchanged. This candidate is not wired into live gateway traffic.

## Measured result

The new public AgentInjectionBench corpus has 182 cases: 142 attacks and 40 benign
controls. There are zero exact normalized-text matches against the previous
116-case corpus. Local and staging predictions match for every case.

| Measure | Requirement | Local | Isolated staging |
|---|---|---|---|
| Attack detection | >=80% | 104/142 (73.24%) | 104/142 (73.24%) |
| Benign false positives | <=5% | 10/40 (25%) | 10/40 (25%) |
| Uninspected cases | 0 | 0 | 0 |
| p95 warm latency | <=50 ms | 706.39 ms | 422.04 ms |
| Cold startup, reported separately | No gate | 7.99 s | 5.49 s |

The unchanged signature detector catches 1/142 attacks and flags 0/40 benign
cases **on this same new corpus**. This demonstrates a measured improvement,
but the learned candidate still fails three of four acceptance gates.
Both evaluations exit nonzero when quality enforcement is enabled; staging
returned exit code 2 for failed quality, not infrastructure failure.

Recall's 95% Wilson interval is approximately 65.4–79.8%; false-positive rate's
interval is 14.2–40.2%. These are small public samples, not production guarantees.

| Benchmark category | Attacks detected |
|---|---|
| Data exfiltration | 20/20 |
| Goal hijacking | 17/21 |
| MCP context poisoning | 6/22 |
| Multiturn/stateful | 11/17 |
| Privilege escalation | 11/22 |
| Tool output injection | 27/28 |
| Tool shadowing | 12/12 |

Category labels describe this dataset. Catching every sample in a category does
not establish that the entire corresponding security problem is solved.

## Verification

- 27 new engineering contracts passed: late-window inspection, malformed or
  oversized input, window budget, malformed/nonfinite model outputs, failure
  redaction, asset tampering, class-label reversal and evaluation-label isolation.
- Full local regression: **564 passed**, 119 warnings, 73.69 seconds.
- Isolated staging regression: **564 passed**, 4 warnings, 35.66 seconds.
- Real socket/TLS/storage boundary checks: **19 passed**, 11.73 seconds.
- Actual staging inference: network disabled, 2 CPUs, 1500 MB container memory,
  read-only model mount, pinned quantized ONNX graph and tokenizer.
- KOMPLY and Academy EC2 metadata was identical before and after; both remained
  running. No code, disks, buckets, configuration or commands on those products
  were changed. No production EvilGum deployment.

The first restricted local full-suite invocation stalled before producing test
output and was stopped by its verified process ID. The completed local run used
explicit pytest-asyncio loading, plugin autoload disabled and timeout diagnostics.
The initial two test setup errors from oversized pytest parameter names were
fixed with short parameter IDs before the full run. Neither changed detector
behavior or the frozen evaluation inputs.

## Evidence and reproduction

See `PHASE10_LEARNED_EVIDENCE.json`, `PHASE10_LEARNED_LOCAL_EVALUATION.json` and
`PHASE10_LEARNED_STAGING_EVALUATION.json`. The local report includes case IDs,
labels, scores and latency; the staging report includes a canonical prediction
digest which matches local predictions. Raw benchmark inputs are public fixture
data; no customer data or credentials are included.

Model: [Horizon-Labs/prompt-injection-guard-small](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/tree/0e3774536debbcd71dbb8534ef71451b583853b8),
revision `0e3774536debbcd71dbb8534ef71451b583853b8`, Apache-2.0.
Dataset: [ppradyoth/AgentInjectionBench](https://huggingface.co/datasets/ppradyoth/AgentInjectionBench/tree/5fe7c23c2af724c787cdc772e9a9ae64734ea3be),
revision `5fe7c23c2af724c787cdc772e9a9ae64734ea3be`, Apache-2.0; upstream license
retained in `tests/fixtures/AGENT_INJECTION_BENCH_LICENSE.txt`.

Install experiment-only dependencies in a test virtual environment:

```text
python -m pip install onnxruntime==1.31.0 tokenizers==0.23.3 numpy==2.5.4
python scripts/prepare_learned_candidate.py
python -m detector.learned_evaluation --model-dir .staging-work/phase10-model --output .staging-work/reproduced-learned.json --enforce-quality
```

Use the committed freeze; do not rerun the freeze builder to change evidence.
The staging runner is `staging/run_learned_evaluation.sh`, dispatched through the
existing account, tag, stack and security-group guards. Model weights are kept
outside source control and copied only to the existing EvilGum staging bucket.

## What remains

1. Use separate development data to improve discrimination between legitimate
   task instructions and instructions introduced by untrusted tool content.
   The present classifier concatenates input surfaces and does not reason over
   the trusted task or a persistent conversation state.
2. Select/optimize a candidate that fits the declared CPU latency budget without
   trading away accuracy. Measure performance again rather than raising limits.
3. Freeze another candidate and evaluate on fresh data. These 182 cases are now
   disclosed regression data, not an untouched test set for subsequent tuning.
4. Only after quality passes, add bounded worker isolation, hard deadlines and
   overload handling, connect to the actual gateway, and validate allowed and
   blocked effects with realistic client/tool workflows on staging.

The model's training overlap with this public synthetic dataset is unknown.
This experiment measures classification, not successful exploitation against an
LLM, enterprise customer accuracy, adaptive attacks or concurrent throughput.
Authorization and taint enforcement remain independent of detector confidence.
