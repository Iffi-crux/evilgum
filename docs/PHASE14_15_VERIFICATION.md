# Phases 14–15 — verified locally, staging skipped

Verified 29 October 2026. Scope: the local EvilGum checkout and synthetic
providers, including real localhost HTTP and the official MCP SDK. No AWS/EC2,
production, KOMPLY or Academy access/changes, and no public release.

| Acceptance | Result |
|---|---|
| Phase 14 gate-integrity and compound-attack tests | 13 passed |
| Phase 14 eight-risk execution gate, before and after Phase 15 | 39 passed on each run |
| Full regression after Phase 14 | 751 passed |
| Phase 15 focused inventory checks | 48 passed |
| Final complete local suite | 799 passed, zero failures/errors/skips |
| Official MCP SDK over real loopback HTTP | Allowed result and denied write recorded; denied provider effect absent |
| Headless Edge operator UI | Inventory views, pagination, text-only rendering, pending-fetch session clearing, CSP and mobile layout passed |
| Dedicated staging acceptance | Skipped by owner; not claimed |

Counts overlap: the risk gate selects existing regression scenarios, and focused
tests are part of the full suite. Do not add them to claim more distinct tests.
The full suite emitted 119 dependency/test warnings; tests remain successful.
These are control/integration tests, not an external certification, penetration
test or proof that every Atlas record is solved.

Phase 14 adds a reviewed eight-risk manifest and a reproducible evidence gate,
plus a compound attack test: untrusted transform output cannot authorize a later
write even when action policy and a valid human approval permit that exact write.
The local provider records no denied write. The gate rejects missing, skipped,
failed or errored evidence, and records model/source/JUnit hashes.

Phase 15 adds an opt-in persistent inventory connected to gateway authorization,
dispatch and response handling. It records tenant-scoped observed agents, tools,
policy-resolved actions and request states. Its authenticated read-only operator
API and UI cannot select another tenant. Arguments, outputs, bearer tokens and
raw provider URLs are excluded from inventory rows. Tests cover restart,
concurrent sequencing, pagination/filter isolation, capacity, fail-closed storage
and audit behavior, and pending/uncertain outcomes rather than invented success.

The inventory scope excludes full transcripts, installed-but-unused connectors,
shadow agents, early malformed/unauthenticated requests, direct provider paths,
and discovery/legacy handshake responses handled before its observation point.
It has a bounded lifetime quota, not automated retention/deletion. Its mutable
metadata projection is not an independently signed forensic export. Detailed
operating limits and activation steps are in `PHASE14_15_RUNBOOK.md`.

The original phase gate still requires staging, which the owner asked to skip.
Phase 10's detector-quality acceptance still fails. Phase 11 staging is still
unverified. Broad Atlas records MCP-017 and CC-020 therefore remain partial,
with their new local controls explicitly recorded. Do not represent this work
as an enterprise production-completion or general fleet-readiness claim.

Reproduction and evidence:

```powershell
$env:GATEWAY_SKIP_AUTOBUILD='1'
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
./.phase01-venv/Scripts/python.exe -m pytest -q -p pytest_asyncio.plugin tests --tb=short --junitxml=.staging-work/phase14-15-local-results.xml
./.phase01-venv/Scripts/python.exe scripts/verify_threat_model.py --output-dir .staging-work/phase14-final
```

Browser harness: `node scripts/verify_operator_ui.cjs` with Playwright available
on `NODE_PATH` and `EVILGUM_TEST_BROWSER_CHANNEL=msedge`. All browser requests
are locally intercepted. Screenshots: `.staging-work/phase15-ui/desktop.png`
and `mobile.png`. `PHASE14_15_EVIDENCE.json` binds exact local reports and source
hashes, and embeds the final eight-risk result.
