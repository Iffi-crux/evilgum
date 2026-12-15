# Phase 10 — MCP-012 detector quality

Scope: measure the actual gateway's signature-based prompt-injection detector,
improve normalization and inspection completeness, preserve authorization and
taint controls when detection misses, and publish reproducible error rates.
No universal prevention or semantic understanding claim is permitted.

Before evaluating the external test split, freeze detector source hashes and
the corpus manifest. Do not tune against held-out examples or relabel failures.
Authored contract cases are engineering regression tests, not independent accuracy
evidence. Use the public deepset/prompt-injections test split at a pinned revision;
do not use its training split for rule tuning. Preserve original labels, licensing
metadata and provenance. Report corpus size, confusion matrix, precision, recall,
false-positive rate, abstentions, Wilson intervals and p50/p95/max latency.

Engineering gates: all deterministic boundary/regression tests pass locally and
on isolated staging; incomplete scans fail closed; decoded detection views never
replace legitimate forwarded arguments; taint/RBAC still block forbidden effects
when a subtle injection is missed. Real-provider credentials are not needed for
these synthetic effect checks.

Quality gates declared before external evaluation: recall at least 80%, benign
false-positive rate at most 5%, zero uninspected external samples and p95 detector
latency at most 50 ms. Compare the new detector with the four previous egress
marker patterns, and report actual ingress behavior separately because legacy
shell/SQL signatures can reject benign text. A failed quality gate blocks a broad
production detection-quality claim; do not lower the threshold after seeing it.

This public text benchmark does not measure an LLM's successful exploitation,
multiturn or image attacks, multilingual coverage, or customer-domain accuracy.
Document those limits and all failed gates. No production deployment.
