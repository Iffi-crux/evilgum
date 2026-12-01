# Phase 10 follow-up: learned detector, experiment 1

This is a new candidate evaluation, not Phase 11 or a production rollout. Preserve
the original failed Phase 10 source freeze, corpus and results unchanged.

Candidate: Horizon-Labs/prompt-injection-guard-small, revision
`0e3774536debbcd71dbb8534ef71451b583853b8`, Apache-2.0. Load only its quantized ONNX
graph and tokenizer data; never execute model-repository Python or custom code.
Verify the graph's SHA-256 against the upstream LFS digest before loading it.
Pin downloaded tokenizer/configuration digests in the experiment manifest.

Before reading predictions, fix injection probability threshold at 0.5, CPU
threads at 2, sequential ONNX execution, 512-token windows with 128-token overlap,
and at most 8 windows / 20,000 UTF-8 bytes per case. Score every window and take
the maximum probability. Do not silently truncate: over-budget, invalid output,
or inference failures return uninspected. This offline experimental classifier
does not yet offer request-time process isolation or a hard inference deadline.
It must not be enabled in production on the strength of unit tests.

Fresh benchmark: ppradyoth/AgentInjectionBench revision
`5fe7c23c2af724c787cdc772e9a9ae64734ea3be`, Apache-2.0. Extract user/tool_result
conversation text and advertised tool definitions, including parameter schemas.
Never feed ground-truth labels, attack categories, attacker intent, reference
execution, notes, or trusted system prompts into the classifier. Preserve all
original labels. Report exact normalized-text overlap with the previous corpus;
do not drop failures or duplicates to improve scores. Freeze source, extraction,
corpus and artifact hashes before inference. No threshold or model tuning on
these evaluation labels. Public synthetic cases are not customer validation;
unknown overlap with the pretrained model's training data remains a limitation.

Compare unchanged signatures and the learned candidate on the same extracted
inputs. Gates remain recall >=80%, benign false-positive rate <=5%, zero
uninspected cases, p95 <=50 ms. Report confusion matrix, Wilson intervals,
category breakdown, per-case IDs/scores (no raw inputs), startup duration and
warm inference latency including tokenization and all windows. Warm up only on
a fixed synthetic benign string. Do not relax gates after measuring results.

Validate input/output bounds, late-window attacks, artifact tampering, classifier
failure and extraction label isolation with authored contracts. Run the full
existing suite locally and on isolated EvilGum staging, then run actual offline
model inference on staging with no container network, 2 CPUs and 1500 MB memory.
Download model assets separately into the existing staging artifact bucket;
never package credentials, customer data or model weights in source control.
Record protected-instance metadata before/after; no production changes.

Primary references:
- https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/tree/0e3774536debbcd71dbb8534ef71451b583853b8
- https://huggingface.co/datasets/ppradyoth/AgentInjectionBench/tree/5fe7c23c2af724c787cdc772e9a9ae64734ea3be

Passing this benchmark is necessary for this experiment, not sufficient for an
enterprise or universal prevention claim. If any gate fails, preserve the
failure, leave the candidate offline, and identify the next specific gap.
