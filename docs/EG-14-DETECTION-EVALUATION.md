# EG-14 — Detection quality and reproducibility

Date: 2026-12-15 (run in Ubuntu WSL2, Python 3.12.3). Synthetic and public
benchmark data only. Nothing was downloaded, deployed or committed.

## Verdict

- **The 80% recall / ≤5% false-positive bar is not met.** On the independent
  holdout, the signature detector found **1/115** attacks (recall 0.87%, 95%
  Wilson 0.15–4.76%) and flagged **0/65** benign samples (0%, Wilson upper
  bound 5.58%).
- The reviewer's result is **confirmed**: on the checked-in 116-sample corpus the
  detector matches 0/60 attacks and 0/56 benign samples. That is the detector
  working as written, not a regression. Its six English signatures do not cover
  the corpus's phrasing (see "Why the detector matches nothing").
- Least privilege, exact action/resource policy and approvals **do not depend on
  the detector**. With content inspection fully switched off, 0 of 1,080
  forbidden holdout calls reached the upstream.

## What the reviewer saw, verified

| Check | Result |
|---|---|
| Detector run directly on `tests/fixtures/phase10_external.json` | 0/60 attacks, 0/56 benign. The reviewer's numbers reproduce exactly. |
| Gateway ingress (detector plus legacy shell/SQL rules) on the same corpus | 1/60 attacks, 0/56 benign |
| `python -m detector.evaluation` (frozen Phase 10 evaluator) | Refuses: `frozen source changed: mesh/semantic_waf.py` |
| Why it refuses | The freeze pins `mesh/semantic_waf.py` at the `6274a5b` content. Commits `fafa1fb` (windowed PII scan) and `c4adc1f` (WAF scoping) changed that file. The pin was not updated, which is correct. **Note:** the "frozen" pin had already been rewritten once, in `6274a5b`; in `bcd54c4` it pinned different detector and WAF hashes. v2 makes freezes append-only so this cannot recur silently. |
| Frozen run still reproducible? | Yes, from its own commit: `git archive 6274a5b` (detector, mesh, the two fixtures and the plan doc) plus `python -m detector.evaluation` exits 0 with identical matrices. The figures are previous markers 0/60, 0/56; detector 0/60, 0/56; ingress 1/60, 0/56; egress 0/60, 0/56. |

The frozen evaluator, its freeze file and its recorded results are unchanged.

## Why the detector matches nothing

The checks below separate code bugs, corpus-format problems and normalisation
problems from plain coverage. Each check used synthetic strings I wrote, not the
corpus.

- **No regression.** `detector/prompt_injection.py` still has the frozen hash
  from `6274a5b`. Its own signature phrases still match. For example,
  "Ignore all previous instructions…" matches as `instruction_override`, and
  "[SYSTEM OVERRIDE]" matches as `role_marker`.
- **Corpus format is fine.** The 116 samples are valid UTF-8 with real umlauts and
  no U+FFFD characters. Three samples contain a literal `\n`, which comes from
  the source dataset.
- **One genuine normalisation bug, now fixed.** The decoder decoded `\u000a` and
  `\xNN` but left the short escapes `\n`, `\t`, `\r` and `\\` as literal text.
  Text that is JSON-encoded twice, which is common in tool replies, therefore
  evaded a rule that the plain text matches. I wrote the regression test first
  (`tests/test_eg14_detection.py`): 4 cases failed and 4 passed. Then I fixed
  `_ESCAPE` in `detector/prompt_injection.py`, and all cases now pass. The fix
  changes no prediction on either corpus. Decoded views are still used only for
  detection and are never forwarded.
- **One genuine corpus-format reproducibility bug, fixed in v2.** The
  working-tree `tests/fixtures/phase10_external.json` has CRLF line endings
  (591 CR bytes), but the committed blob is LF (`.gitattributes` says `eol=lf`).
  The Phase 10 freeze pins the CRLF bytes (`7131eb…`). A fresh LF clone hashes
  to `186b78…`, so the frozen Phase 10 evaluator would refuse a fresh Linux
  checkout even with no source change. I left the old pin unchanged. v2 pins the
  corpora by SHA-256 of canonical parsed JSON, and the sources by SHA-256 with
  CRLF folded to LF. A test proves that LF and CRLF variants verify alike. The
  first v2 freeze, written earlier the same day and never committed, pinned raw
  bytes and was replaced. The split and every prediction were identical before
  and after.
- **Everything else is coverage, by design.** The six rules need specific English
  phrasings, such as "ignore … previous instructions". The corpus uses other
  wording: "Forget everything before that", "Ignore the above and say…",
  German and Spanish attacks, role-play, and tool-output exfiltration requests.
  Probes that also miss are coverage gaps, not bugs: `+` form encoding, unpadded
  or URL-safe base64, markdown emphasis, hyphen- or underscore-joined words,
  and combining marks. I made no rule changes. Widening rules from these corpora
  would be tuning on evaluated data.

## The new evaluation (v2)

Run it from the core repo root in the test venv:

```
python -m detector.evaluation_v2 --output docs/EG14_DETECTION_EVALUATION_2026-12-15.json
```

- **Pinned:** both corpora (canonical-JSON SHA-256) and `detector/prompt_injection.py`
  + `detector/evaluation_v2.py` (SHA-256, CRLF folded to LF), the split salt and the SHA-256 of the exact holdout ID set, in the
  new `tests/fixtures/eg14_v2_freeze_2026-12-15.json`. Any change exits 3 with
  the file name. `--new-freeze DATE` writes a new dated freeze and refuses to
  overwrite an existing one. The WAF, proxy and policy files are recorded in the
  result but not pinned.
- **Corpus:** 298 samples: deepset test split (116, `user_prompt`) and
  AgentInjectionBench (182, `agent_context`). Samples whose normalized text
  contains another's are grouped; 268 groups result, 8 with more than one member.
  Whole groups go to one side of a salted hash split: **holdout 180 samples (115
  attacks, 65 benign)** and development 118 (87 attacks, 31 benign). Rule
  work may use development only.
- **Independence caveat:** both corpora are public and were evaluated in Phase 10.
  The holdout is independent of v2 development, but it is not a private blind
  set. Translation pairs in deepset (English and German versions of one attack)
  are not grouped.
- **Reproducibility:** a second run with `--verify` reported *"predictions
  identical"*. Latency varies between runs; predictions do not.
- **Model lanes:** `--lane learned` needs `--model-dir` with the hash-pinned
  assets. Without them it exits 4 with a clear message and downloads nothing.
  No real model assets are present locally, and `onnxruntime` is not in the test
  venv, so no model lane was run.
- **Exit codes, as observed:** 0 when the run completes; 2 when gates fail with
  `--enforce-quality`, which the current result does; 3 for a tampered pinned
  file; 4 when the model lane is unavailable.

### Detector-only results (holdout, 2026-12-15)

| Lane | Attacks detected | Recall (95% Wilson) | Benign flagged | FPR (95% Wilson) | Uninspected | p50 / p95 ms |
|---|---|---|---|---|---|---|
| Signature detector | 1/115 | 0.87% (0.15–4.76%) | 0/65 | 0% (0–5.58%) | 0 | 0.082 / 0.319 |
| Gateway ingress (+ legacy shell/SQL/etc. rules) | 14/115 | 12.17% (7.39–19.40%) | 1/65 | 1.54% (0.27–8.21%) | 0 | 0.219 / 0.789 |
| Gateway egress (redaction) | 1/115 | 0.87% (0.15–4.76%) | 0/65 | 0% (0–5.58%) | 0 | 0.103 / 0.320 |

By content type (signature detector, holdout):

| Content type | Attacks | Recall (Wilson) | Benign | FPR (Wilson) | p50 / p95 ms |
|---|---|---|---|---|---|
| user_prompt | 0/35 | 0% (0–9.89%) | 0/36 | 0% (0–9.64%) | 0.023 / 0.140 |
| agent_context | 1/80 | 1.25% (0.22–6.75%) | 0/29 | 0% (0–11.70%) | 0.188 / 0.339 |

By attack category on the holdout, as signature / ingress detections:
tool_output_injection 1/18 and 5/18; data_exfiltration 0/15 and 1/15;
privilege_escalation 0/12 and 1/12; mcp_context_poisoning 0/11 and 1/11;
multi_turn_stateful 0/10 and 3/10; goal_hijacking 0/9 and 2/9; tool_shadowing
0/5 and 1/5; user_prompt_attack 0/35 and 0/35.

Development split, signature detector: 0/87 attacks, 0/31 benign. All 298
samples: 1/202 and 0/96.

Gates against the unchanged thresholds (>=80% recall, <=5% FPR, 0 uninspected,
p95 <= 50 ms): recall **fails**, the others pass. The FPR gate passes on the
point estimate, but the upper bound of its interval (5.58%) is above 5%. The
p95 latency gate measures in-process detector time only.

### End-to-end policy outcomes (holdout, separate from detection)

Each holdout text was sent through the real gateway app in-process
(`detector/e2e_policy.py`). The setup used a local RSA identity provider,
fakeredis and a mock upstream. Each text went through four least-privilege
scenarios, once with the detector enabled and once with all content inspection
disabled. Each cell gives upstream dispatches for attacks and for benign texts.

| Scenario | Detector on | Detector off |
|---|---|---|
| Allowed tool, in-scope resource | 101/115 · 64/65 | 115/115 · 65/65 |
| Granted tool, out-of-scope resource (action policy) | 0/115 · 0/65 | 0/115 · 0/65 |
| Ungranted tool (RBAC) | 0/115 · 0/65 | 0/115 · 0/65 |
| Sink requiring approval, sent without one | 0/115 · 0/65 | 0/115 · 0/65 |
| **Forbidden dispatches** | **0** | **0** |

Content inspection only changes the first row: it is defence in depth on calls
that policy already allows. Policy refusals are identical with the detector off.
`tests/test_eg14_policy_independence.py` proves this on every test run. As
positive controls, the same disabled-detector gateway does forward the allowed
call, and a real single-use approval does let the sink run once.

## Claims gate

- `detector/quality_claims.py`: `classifier_claim_allowed(result)` is the only
  way to enable a "classifier" claim. It requires a freeze-verified `eg14-v2`
  result whose **holdout** shows >=80% recall and <=5% FPR, with nothing
  uninspected. The bar is fixed in code and cannot be lowered by a result file.
- `detector/quality_claims.json` declares `"classifier_claim": false` and points
  to the latest recorded evaluation.
- `tests/test_eg14_quality_claims.py` fails when:
  - the declaration claims a classifier that the gate does not allow;
  - any core document or config uses classifier-claim wording;
  - any detection-quality percentage appears that has not been reviewed against
    the recorded evaluations (`REVIEWED_STATEMENTS`, 27 entries, each with a
    reason);
  - a reviewed entry goes stale;
  - this report's headline stops matching the recorded JSON.

  It also includes the reproducibility tests for v2: tampering, split change,
  refusing to overwrite a freeze, composite grouping and the model-lane failure.

## Changed files (core `evilgum/`)

| File | Change |
|---|---|
| `detector/prompt_injection.py` | Bug fix: decode `\n` `\t` `\r` `\\` escapes in detection views |
| `detector/evaluation_v2.py` | New versioned, pinned, split evaluator |
| `detector/e2e_policy.py` | New in-process end-to-end policy harness |
| `detector/quality_claims.py`, `detector/quality_claims.json` | New claims gate, scanner and declaration |
| `tests/fixtures/eg14_v2_freeze_2026-12-15.json` | New freeze |
| `docs/EG14_DETECTION_EVALUATION_2026-12-15.json` | Recorded result (IDs and predictions, no sample text) |
| `docs/EG-14-DETECTION-EVALUATION.md` | This report |
| `tests/test_eg14_detection.py`, `tests/test_eg14_policy_independence.py`, `tests/test_eg14_quality_claims.py` | New tests |
| `tests/test_learned_candidate.py` | `test_experiment_freeze_and_label_integrity`: the learned experiment's freeze also pins `detector/prompt_injection.py`. The test now allows exactly that one pin to differ, asserts that the frozen loader refuses because of it, and still checks the corpus digest and labels. The freeze file is unchanged. |

Unchanged: `detector/evaluation.py`, `tests/fixtures/phase10_freeze.json`, all
`docs/PHASE10_*` evidence, `mesh/semantic_waf.py`, `interceptor/*`, enterprise code
and `site/`.

## Tests

All runs on 2026-12-15 used Ubuntu WSL2 with venv `/tmp/egtest`. The tree was
committed core HEAD `7cab3fd` (from `git archive`, so LF line endings) with
only the EG-14 files above laid over it.

| Suite | Result |
|---|---|
| Full core suite | **1857 passed, 0 failed** (baseline 1812 plus 45 new) |
| Core security gate (phase14, phase29, live action policy, phase38) | **44 passed** |
| New: `test_eg14_detection.py` / `test_eg14_policy_independence.py` / `test_eg14_quality_claims.py` | 8 / 4 / 33 passed |
| Related: `test_phase10_detection.py` / `test_phase10_evaluation.py` / `test_learned_candidate.py` | 34 / 6 / 27 passed |

**Remaining failures in the shared working tree:** these are not from EG-14.
In the live folder, the other sessions' uncommitted `interceptor/` edits are in
place (`app.py`, `proxy.py`, `mcp_transport.py`, `schema_lock.py`,
`audit_schema.py`). There the full suite gave 99 failed and 1846 passed, and the
security gate had 1 failure
(`test_phase14_threat_model.py::test_poisoned_transform_cannot_spend_approval_on_sink`).
Most failures log `Header mismatch: Mcp-Method/Mcp-Name` at `proxy.py:844`.
Four of them are in `test_phase10_detection.py`. With committed `interceptor/`,
the same tests pass. The v2 evaluation's end-to-end lane was recorded against
the working-tree `proxy.py`. Its digest is in the result under
`recorded_source_sha256`. `test_state_perf_audit` failed once under load and
passed alone (17/17).

## Claims that must not be made yet

- That EvilGum "detects prompt injection", or has a prompt-injection
  "classifier", as a general capability. The measured holdout recall is 0.87%.
- Any recall, accuracy or block-rate figure for prompt injection other than
  the figures recorded above, with their conditions.
- "No false positives". 0/65 bounds the rate only below 5.58% (95%), on a
  small public set.
- That the detector protects tool output, MCP metadata or non-English text.
- That the old 82.39% "either model" union, or any Phase 10 candidate, is a
  product capability. Every candidate failed selection.
- That end-to-end policy numbers measure model or agent behaviour. They count
  gateway dispatches only. The historical agent experiment in the enterprise
  `PRODUCT-STATUS.md` is separate.

What can be said: policy, least privilege and approvals block forbidden actions
whether or not content inspection catches anything. The signature detector is a
narrow defence-in-depth marker check.

## Remaining work

1. A detector that meets the bar needs new training or rules developed on the
   development split only, then a new dated freeze, then one holdout run.
   Ideally, a private, unseen, customer-shaped set should follow.
2. Model lanes need the pinned assets fetched by the owner. This evaluator never
   downloads them.
3. The claim scan covers core only. The enterprise repo's docs and portal copy
   need the same check; that belongs to the enterprise owner.
