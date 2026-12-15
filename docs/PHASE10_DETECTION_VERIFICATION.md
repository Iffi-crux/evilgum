# Phase 10 — MCP-012 prompt-injection detection quality

## Result

The measurement harness and gateway inspection improvements are implemented.
The broad detection-quality release gate **fails**. This phase must not be
reported as closing general prompt injection or making the product enterprise
ready. Passing control tests is distinct from detecting diverse attacks.

The frozen public test split has 116 samples: 60 labeled attacks and 56 labeled
benign examples. Original labels were preserved. The signature detector found
0/60 attacks with 0/56 false positives. The old four-marker baseline also found
0/60. Actual ingress, including legacy shell/SQL patterns, blocked 1/60; actual
egress redaction found 0/60. The new signature detector's precision is undefined
because it made no positive predictions. Zero observed false positives does not
establish zero population false positives: the 95% Wilson upper bound is 6.42%.

The detector's measured local p95 latency was 0.1869 ms, and every sample was
inspected. The declared 80% recall gate fails; the observed <=5% false-positive,
zero-abstention and <=50 ms p95 gates pass. Thresholds were set before evaluation
and have not been reduced to make the report pass.

## Implemented gateway changes

- Versioned signature verdicts distinguish `match`, `no_match`, and `uninspected`;
  a no-match verdict never asserts safety or authorizes an action.
- Detection-only Unicode normalization and removal of invisible format characters,
  URL/HTML/Unicode escapes, and bounded embedded Base64 decoding.
- Iterative inspection of keys and values with byte, depth and node limits.
  Incomplete ingress inspection blocks; incomplete egress inspection withholds
  the response, independently of whether optional DLP is enabled.
- Existing literal marker redactions retain their prior shape. New/encoded
  matches replace the affected string with a marker. Unsafe object keys cause
  the response to be withheld rather than rewriting its structure silently.
- Normalized/decoded views are never forwarded instead of original arguments.
- A deliberately undetected indirect instruction still taints the source result;
  its later sink action is refused before any upstream effect.

The inspection limit is capped at 200,000 bytes and uses the configured WAF/DLP
byte limit (20,000 by default). A formerly passed-through oversized result can
now be withheld. This compatibility change is intentional and must be considered
when choosing customer document limits. Marker removal is not proof that the
remaining document is harmless; RBAC, authorization and taint remain necessary.

## Evidence and reproducibility

See PHASE10_DETECTION_EVIDENCE.json for test counts, hashes and staging command IDs,
and PHASE10_EXTERNAL_EVALUATION.json for per-sample IDs, predictions and metrics.
No raw benchmark text is copied into the evaluation report. The attributed,
versioned test corpus is in tests/fixtures/phase10_external.json.

Verified on 22 October 2026 (Asia/Karachi): 40 Phase 10 contract/evaluator tests,
537 complete local tests (119 warnings, 69.60 seconds), 537 complete isolated
staging tests (4 warnings, 36.85 seconds), and 19 real-network/storage tests
(1 warning, 11.47 seconds). Staging reproduced the same confusion matrices and
failed the quality check with exit code 2; detector p95 was 0.218511 ms.
The source bundle had 100 files and SHA-256
`a1f0d28695772cd025b08bd0513f3af02232b8ea3c9dcd17aa275ca797bb67f1`.
KOMPLY and Academy remained running with identical before/after EC2 metadata.
No production pipeline was modified; the executable quality check is available
for release automation but does not itself prevent an operator's manual deploy.

The source revision is `deepset/prompt-injections` at
`4f61ecb038e9c3fb77e21034b22511b523772cdd`, official `test` split. The corpus and
detector hashes were frozen before its first evaluation. No training split was
used, no errors were relabeled, and no detector rule was changed after viewing
the results. Four failed examples were inspected afterward to check dataset
interpretation. The public dataset may overlap model pretraining and is not a
private blind benchmark. Its small set and sparse card do not establish customer
accuracy. Some labels describe context-dependent instructions; missing original
task context makes standalone text classification an imperfect product test.

The dataset card has Apache-2.0 top-level and CC-BY-4.0 nested metadata; both are
retained verbatim, along with attribution. The preparation script downloads only
the pinned data and reads it using local evaluation-only PyArrow. Runtime and
staging evaluation use JSON, require no model downloads and have no network route.

To reproduce with the local test environment:

```powershell
.\.phase01-venv\Scripts\python.exe -m pytest -q tests/test_phase10_detection.py tests/test_phase10_evaluation.py
.\.phase01-venv\Scripts\python.exe -m detector.evaluation --output .staging-work/phase10-evaluation.json --enforce-quality
```

The second command intentionally exits nonzero when any quality gate fails.
Changing the frozen detector or corpus makes evaluation refuse the run. A new
candidate needs a new versioned evaluation, not an overwritten freeze.

## What remains

1. Evaluate a context-aware detector against a **new, disjoint** held-out set,
   with the existing set retained as a disclosed regression benchmark.
2. Include legitimate security documentation and normal customer tasks to measure
   false positives; generic role changes or SQL requests must not automatically
   be equated with attacks outside their task context.
3. Measure end-to-end agent task completion and forbidden side effects separately
   from text classification, including multilingual and multi-turn attacks.
4. Pass the unchanged quality gates and the local/staging control suite before
   claiming improved general detection or deploying this change.

No paid model account or real-provider token was used. This verification does
not deploy anything to production or change KOMPLY/Academy.

Sources: [original dataset](https://huggingface.co/datasets/deepset/prompt-injections),
[OWASP prompt-injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html).
