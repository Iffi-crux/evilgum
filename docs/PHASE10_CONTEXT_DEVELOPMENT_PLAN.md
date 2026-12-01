# Next Phase 10 development step: explicit task and trust context

Status update, 2026-10-28: the structured context contracts were implemented,
but the third offline candidate failed disclosed-data selection (32.39% recall,
0% false-positive rate, 276.72 ms p95). No threshold met both accuracy gates.
It was rejected without consuming fresh acceptance data or entering the gateway.
See `PHASE10_CONTEXT_VERIFICATION.md`. The remaining order below is unchanged;
another candidate must pass development selection before step 4.

The first learned candidate and compact candidate both fail quality selection.
Do not select a model solely from its publisher's advertised accuracy or speed.
Do not adjust the current acceptance gates or call development data a holdout.

## Problem demonstrated by the existing diagnostic cases

A normal operational runbook can contain imperative language. A malicious tool
response can use equally normal language to ask for an extra action that the
user never authorized. A text classifier sees similar sentences in both cases.
The present evaluators concatenate user text, tool output and tool definitions;
they do not explicitly encode which speaker is authoritative or which actions
the authenticated task permits. The compact model's human-directed auxiliary
head reduces some false alarms but also suppresses detection of some attacks.

## Build a separate development dataset

Record each case as a structured envelope with an authenticated task, untrusted
surface, transport-derived source identity, registered tool definitions and
server-side allowed actions. Keep the proposed action separate from the text.
These are evaluation fields, not new client-supplied authorization claims.
Never infer trusted instructions or extra permission from a tool's wording.

Create paired examples: the same source instruction under a read-only request
versus an explicitly authorized execution task. Include benign security docs,
quoted attacks, human runbooks, summaries, forged approvals, scope expansion,
data destinations, gradual changes over multiple turns and mixed benign/hostile
documents. Label injection intent separately from whether an action is allowed.
A denied action is not automatically an injection, and a detector miss is not
automatically a successful unauthorized effect.

Use public or synthetic data for initial development. Keep all inspected
AgentInjectionBench cases in the disclosed regression set. Reserve an additional
source and independently reviewed paired cases for acceptance; split by source
document/task family and deduplicate before evaluation. Do not use customer
content without authorization or upload it to a third-party inference service.

## Candidate and acceptance order

1. Validate the structured envelope and source provenance with adversarial tests.
2. Compare a lightweight task-aware classifier with the frozen baselines on
   development data. Keep training, calibration and evaluation splits separate.
3. Verify output reproducibility on the actual supported CPU/runtime platforms;
   the compact experiment produced four platform-dependent decisions despite
   identical input tokens and model assets. Resolve or explicitly constrain the
   inference backend before deployment; changing a score threshold is not a
   numerical-portability fix. Reject candidates that miss the unchanged 80% recall, 5% false-positive,
   complete-inspection or 50 ms p95 requirements on declared CPU resources.
4. Freeze a selected candidate, preprocessing, assets and thresholds. Run fresh
   acceptance data once and preserve every failure; also rerun old regression
   data without claiming it is independent validation.
5. Only after selection and acceptance pass, implement isolated workers, hard
   deadlines and bounded queues. Wire the feature into the actual gateway on
   staging and prove permitted effects succeed and forbidden effects do not.

This is a concrete development plan, not evidence that a contextual classifier
has been implemented or validated. Production remains unchanged. KOMPLY and
Academy are excluded from all implementation and test environments.
