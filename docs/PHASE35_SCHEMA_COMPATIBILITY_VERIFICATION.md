# Phase 35 local verification — 7 November 2026

Command prefix: `.phase01-venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase35_schema_compatibility.py --tb=short | 10 passed, 1 warning, 0.24s |
| tests/test_phase27_revocation.py tests/test_phase28_independent_effects.py tests/test_phase29_adversarial_eval.py tests/test_phase30_shadow_agents.py tests/test_phase31_bypass_guard.py tests/test_phase32_containment_timing.py tests/test_phase33_oauth_redirect.py tests/test_phase34_workflow_approval.py tests/test_phase35_schema_compatibility.py --tb=short | 75 passed, 1 warning, 5.50s |

Both commands exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- **Semantic Equivalence Conversion (`interceptor/schema_adapter.py::adapt_schema_for_gemini_n8n`)**:
  - Automatically translates `const` parameters into single-element `enum` arrays with inferred scalar types (`string`, `integer`, `number`, `boolean`).
  - Converts nested object properties and array item schemas recursively.
  - Generates valid draft 2020-12 / OpenAPI 3.0 schemas accepted by Gemini function calling without triggering HTTP 400.
- **Fail-Closed Conversion Boundaries**:
  - Rejects unconvertible keywords (`$ref`, `$defs`, `definitions`, `pattern`, `format`, `if`, `then`, `else`, `not`) with `IncompatibleSchemaConversionError`.
  - Ensures security constraints are never silently dropped or weakened.
- **Authoritative Ingress Validation (`interceptor/schema_adapter.py::SchemaCompatibilityAdapter`)**:
  - Maintains dual-layer security: client-facing tools receive compatible schemas, but inbound arguments are validated against the authoritative, unflattened original schema compiled with `Draft202012Validator`.
  - Inbound arguments deviating from `const` (e.g. `workspace: "production"` instead of `"approved"`), out-of-bound numbers, or hidden properties fail closed.
- **Tool Declaration Preservation**:
  - Preserves tool names, descriptions, and metadata while safely projecting compatible `inputSchema` definitions.

## Incomplete acceptance gates

Live cloud Gemini API network function-calling invocation against Google Cloud endpoints
remains an external cloud dependency. Local schema parsing, adaptation, Gemini parser
simulation, and authoritative gateway enforcement are verified. Earlier acceptance gaps remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.

