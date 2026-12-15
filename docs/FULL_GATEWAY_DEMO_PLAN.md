# Gateway demo coverage plan

Goal: account for every implemented gateway capability and clearly show what is
demonstrated, how it is tested, and what is not integrated or verified. A test
of one scenario does not prove all cases of a feature.

1. Inventory gateway routes, middleware, adapters and control modules against
   their tests and deployment configuration. Distinguish runtime integration
   from standalone primitives and planned features.
2. Map each capability to a reproducible test with a visible expected result.
   Group related cases to keep the meeting usable. Expose unsupported and
   untested cases as limitations, not as passing controls.
3. Run all mapped tests locally in the project virtual environment. Exercise
   the page, authentication and failure handling, then run them on the
   dedicated EvilGum staging instance only.
4. Deploy the reviewed demo to staging, verify the HTTPS page and scenarios,
   and update the slide deck and meeting script to match the evidence.
5. Record uncovered features and any failures; do not claim full coverage until
   each inventory item has a verified demonstration or an explicit limitation.

The existing hosted demo has real GitHub read, denied write and approved write
and seven synthetic scenarios. Local additions cover argument validation, OAuth
scope, DNS rebinding, tenant isolation, audit integrity, signed audit export,
signed policy and action lineage. The latter four are standalone tests; they
do not establish live gateway enforcement. All eight additions passed locally,
in the staging container (14 test cases), and through the authenticated hosted
demo on 29 October 2026. Five further synthetic scenarios covering known prompt
injection, sensitive-value sinks, MCP compatibility, output validation and rate
limiting also passed through the hosted demo on 29 October. All 20 synthetic
scenarios were rerun and passed, and all three GitHub actions passed, including
approved issue #10. The meeting deck's verification slide was updated and the
hosted download matched the validated file. The exposed meeting password was rotated;
the new login was verified and saved in `.staging-work/meeting-login.txt`.

## Current demo coverage map

| Area | Demo and limits |
| --- | --- |
| MCP to GitHub | Real disposable-repository read, denied unapproved write and approved issue creation; test identities and simulated Redis/audit. |
| Identity and authorization | Synthetic roles, delegated identities, tenant cache/revocation isolation, OAuth scope and one-use approval. |
| Mediation | Synthetic signed intent verification, alteration and replay denial; GitHub approved write illustrates the adapter path. |
| Inputs and outputs | Synthetic input and output schema validation; changed tool schema quarantine. |
| Content and data | Synthetic known prompt-injection example, tainted output and sensitive-value sink blocking. Detection coverage remains limited. |
| Network | Synthetic private-network and DNS rebinding denial. |
| Operational limits | Synthetic rate-limit exhaustion; this is not a capacity benchmark. |
| Evidence | Synthetic gateway inventory plus standalone audit tamper, signed export, signed policy and lineage component tests. |
| Compatibility | Synthetic modern-to-legacy MCP bridge. |

Not demonstrated end to end: every configuration and mode, all failure paths,
real customer identity providers, multiple third-party providers, independent
provider effect on every scenario, durable production audit, real multitenant
isolation under load, multi-node failover and production deployment. Modules
that exist in source are not automatically proof of an enabled gateway feature.
The mechanically generated module inventory identifies direct imports but is
not a full manual review of every module or configuration.
Independent customer security review and production readiness are separate.
