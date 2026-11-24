# Phase 2 — excessive downstream privilege

## Security property

For the supported GitHub Issues workflow, a caller can perform only the exact
tenant, agent, action and repository granted by policy. Provider credentials
stay in the adapter and are split by privilege: read-only listing uses a
different fine-grained token from issue creation. Broad/shared caller tokens,
unknown actions, repositories and direct adapter calls fail before GitHub.

## Completion gates

1. Exact action/resource policy denies every unmatched coordinate.
2. Adapter has exact repository allowlists and separate read/write credentials.
3. Caller authorization and arbitrary secret headers never reach GitHub.
4. Missing, identical or malformed provider credentials fail startup.
5. Allowed read/write calls use only their assigned credential.
6. Denied, replayed, altered and direct calls create zero provider effects.
7. Focused and complete local suites pass.
8. Dedicated EvilGum staging suite passes and protected instances are unchanged.

Real GitHub acceptance remains a separate customer/provider test until a
disposable repository and restricted fine-grained tokens are supplied.
