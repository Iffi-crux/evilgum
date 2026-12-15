# EG-24 pin freshness and EG-25 experimental stateful recovery

Date: 2026-12-15. Base: core `9ab6ae6` (`work/enterprise-acceptance`), enterprise `17ae398`.
Nothing is committed. Synthetic data only; every upstream in these tests is an in-process fake.

## EG-24: Pin freshness

### What the review found, checked against the current code

- `schema_lock.py` kept a `verified` set with no observation time. Once a tool had matched its pin, it stayed callable for the life of the process. A later change to the upstream definition was caught only if some client happened to list tools again.
- `proxy.py` `reverify_pins` re-observed only after a restart (`needs_observation`). It returned nothing, so the caller could not tell a successful refresh from a failed one. A failed refresh was recorded and the call then went ahead on the old observation if one existed.
- `README.md` line 77 said "detected metadata drift quarantines the tool on subsequent listing". That wording can be read as detecting any change to a tool. A schema pin cannot detect a change in what a tool does when its advertised schema stays the same.

### Change

- **Maximum observation age.** `PolicyConfig.schema_pin_max_age_seconds` defaults to 300 seconds. It can be set with the `SCHEMA_PIN_MAX_AGE_SECONDS` environment variable or `security.schema_pin_max_age_seconds` in `config.yaml`. The value must be finite, greater than 0 and at most 86,400 seconds (`SCHEMA_PIN_MAX_AGE_LIMIT`). `load_policy` and `create_app` refuse any other value (`validate_pin_max_age`).
- **High-impact tools.** `cfg.is_sink(tool)`: any tool with a sink capability (network egress, shell, filesystem write or state write). Under `default_deny_unclassified_sinks` (the default), an unclassified tool also counts. Source and transform tools are not refreshed because of age, but they still need a matched observation after a restart, as before.
- **Observation age.** `SchemaLock.observed_at` records when each tool's live definition last matched its pin, using `SchemaLock.clock` (monotonic). Only `check()` sets it. Drift and invalid schemas clear it. `observation_age()` and `observation_stale()` are new. An unknown observation time counts as stale.
- **Re-observe before the call.** When a high-impact tool's observation is older than the maximum age, `_authorize_element` runs the existing single-flight `reverify_pins` refresh before `check_call`. `reverify_pins` now returns `"observed"` or `"unavailable"`.
  - A refresh that shows a changed description, schema or annotations quarantines the tool. The call is denied and nothing is forwarded.
  - If the tool is still stale after the check, the call fails closed with a `deny_schema` record, which is the request's EG-16 terminal record (`final: "deny"`). The record carries a typed `reason_code`:
    - `schema_refresh_unavailable`: the listing failed, the refresh is in its 5-second cooldown, or the upstream is session-bound (experimental stateful mode cannot be refreshed out of band).
    - `schema_pin_stale`: the refresh worked but no longer lists the tool.
  - Both codes are in `audit_schema.TERMINAL_REASON_CODES`. `arecord` accepts an optional `reason_code` for this.
- **README.** The rug-pull row now says what the control covers: an approved pin matched against the live listing, quarantine of changed descriptions, schemas or annotations when a listing is observed, a 5-minute re-observation for high-impact tools, and fail-closed handling when that refresh is unavailable. It also states that a server can change what a tool does without changing its schema, and that no schema check detects that.

## EG-25: Experimental stateful recovery

### What the review found, checked against the current code

- The review cited `proxy.py` lines 1076–1093; that code is now the stateful branch of the upstream dispatch. If initialization failed after the upstream had issued a session ID and the gateway then confirmed that session closed, the original exception was re-raised anyway. The manager treated this as an unknown outcome and left the journal at `creating`, so the identity stayed blocked although the upstream state was known. Recovery after a confirmed close was therefore impossible.
- The review cited `upstream_sessions.py` lines 147–164 and 193–212. Without a journal (the in-memory manager), a failed initialization left no state behind, so a second `initialize` replayed it. A successful answer with no session ID failed ID validation and was also left as ambiguous.
- Every `SessionUnavailable` reached the client as the same generic 502 with no typed EG-16 reason. Operators had no count of active, ambiguous and orphaned sessions.

### Change

`upstream_sessions.py` now ends every initialization in exactly one state:

| Outcome | How it is known | Journal | Next `initialize` |
|---|---|---|---|
| created | upstream returned a result and a valid session ID | `active` | closes it (confirmed) first, then creates |
| not created | `send` raised `SessionNotCreated`, or returned a result without an ID | cleared | allowed |
| created, confirmed closed | `send` raised `SessionClosedAfterFailure` | cleared | allowed |
| cleanup pending | `send` raised `SessionCleanupPending` | `orphaned` | closes the orphan first; if the close fails nothing is created |
| ambiguous | any other failure: outcome unknown | `creating` kept, **in memory too** | refused (`outcome='ambiguous'`), never replayed; operator review |

- `SessionUnavailable.outcome` now says which case applies: `ambiguous`, `closed`, `not_created`, `cleanup_pending`, `expired`, `capacity` or `initialize_required`.
- `UpstreamSessions.status()` returns the counts of `active`, `ambiguous` and `orphaned` sessions, with no identities or session IDs.
- In `proxy.py`, `send_upstream` raises `SessionClosedAfterFailure` once the close of an issued session is confirmed. Cancellations, which are not ordinary exceptions, stay ambiguous.
- Each `SessionUnavailable` becomes a typed EG-16 terminal outcome with the same 502 status as before. The response body never contains a session ID. The mapping is:
  - `upstream_session_closed`, `_not_created`, `_cleanup_pending` and `_expired` are `error`;
  - `upstream_session_ambiguous` and `upstream_session_unavailable` are `refused`.
- A new ambiguous `initialize` failure is recorded as `error` with `upstream_session_ambiguous`.
- A `SessionUnavailable` raised for a request with a runtime intent still takes the existing generic path, so the runtime outcome is recorded first.

### Still experimental

The mode remains behind `MCP_UPSTREAM_STATEFUL_EXPERIMENTAL=true`, which is off by default. The production builder (`interceptor/app.py`, unchanged) also requires MCP 2025-11-25, a session key file and enforce mode. The module docstring, the `proxy.py` call site and `README.md` now say the mode is experimental.

**Tests that pass now** (in-process fakes):
- recovery after a confirmed close, both in the manager and through the gateway;
- an orphan is closed before a replacement is created after a restart, and nothing is created while that close fails;
- an ambiguous creation is not replayed, in memory, across a restart, or through the gateway;
- `status()` after a restart, and `reap` leaving the ambiguous record for the operator;
- typed terminal outcomes, and cross-identity isolation (existing test).

Here "restart" means a new `UpstreamSessions` over the same encrypted journal file.

**Still needs a real upstream before the flag can be removed:**
1. Interoperability with real 2025-11-25 stateful servers, such as the official SDK's streamable HTTP stateful mode and at least one third-party server. This covers whether servers issue `MCP-Session-Id` on error responses, their 404-expiry behaviour, and their `DELETE` semantics.
2. A real process restart: kill the worker during `initialize`, restart through `configured_sessions` with the journal marker, then reconcile the session.
3. Real timeouts and network partitions in the middle of `initialize`.
4. `close_upstream_session` treats 405 as closed. Under the MCP specification, 405 means the server does not let the client end the session, so the session lives until the server expires it. EvilGum discards the ID and never reuses it, so this is not a replay of an ambiguous creation. But for a server that answers 405, "confirmed closed" overstates the result. Decide this against real servers. This change leaves it as it was, so that orphans on such servers do not become permanently unrecoverable.

## Changed files (core `evilgum/` only)

| File | Ticket | Change |
|---|---|---|
| `interceptor/config.py` | EG-24 | `schema_pin_max_age_seconds`, `SCHEMA_PIN_MAX_AGE_LIMIT`, `validate_pin_max_age`, env/yaml loading |
| `interceptor/schema_lock.py` | EG-24 | `observed_at`, `clock`, `observation_age`, `observation_stale`; cleared on drift or invalid schema |
| `interceptor/audit_schema.py` | EG-24, EG-25 | eight terminal reason codes (shared file; additive only) |
| `interceptor/proxy.py` | EG-24, EG-25 | `create_app` startup validation (`PIN_MAX_AGE`), `arecord(reason_code=)`, `pin_stale` and the `reverify_pins` status, the freshness check in `_authorize_element` after the action policy, and the stateful dispatch (`send_upstream`, `upstream_sessions.request`). Line numbers move because other sessions edit this file at the same time. |
| `interceptor/upstream_sessions.py` | EG-25 | outcome classes, `SessionUnavailable.outcome`, `status()`, `_forget`, in-memory `creating` state |
| `README.md` | EG-24, EG-25 | rug-pull wording; experimental stateful note |
| `tests/test_eg24_pin_freshness.py` | EG-24 | new, 16 tests |
| `tests/test_eg25_stateful_recovery.py` | EG-25 | new, 9 tests |

Other sessions edited parts of `proxy.py` (stop-grants, tasks) and `audit_schema.py` while this work ran. This change stayed within the pins-sessions regions and the additive reason-code list.

## Tests

### Failing first

The new tests were run against the HEAD versions of the five interceptor files. The only addition was empty stubs of the two new exception names, so the module could be imported.

- EG-24: 14 of 16 failed.
- EG-25: 9 of 9 failed.

The two EG-24 tests that passed are guards: a fresh pin is not refreshed, and a low-impact tool is not refreshed because of age. They pass before and after the change. Some EG-25 manager failures come from the new API (`outcome`, `status()`). The behavioural failures are:
- the gateway blocked recovery after a confirmed close ("Unknown upstream initialization outcome requires review");
- the in-memory manager replayed an ambiguous `initialize`.

### After the change

| Suite | Result | Baseline |
|---|---|---|
| EG-24 `tests/test_eg24_pin_freshness.py` | 16 passed | new |
| EG-25 `tests/test_eg25_stateful_recovery.py` | 9 passed | new |
| Related (sessions, store, transport, EG-16, schema re-observation) | all passed | n/a |
| Core full | 2038 passed, 27 failed | 1949 passed |
| Security gate (4 modules) | 44 passed | 44 passed |
| Enterprise full (`PYTHONPATH=core:.`) | 1868 passed, 40 failed, 42 errors, 44 skipped | 1861 passed / 28 failed / 42 errors (environment only) |

The related-suite figure covers 58 tests: the two new files plus `test_upstream_sessions`, `test_stateful_gateway`, `test_upstream_session_store`, `test_mcp_transport`, `test_eg16_terminal_outcomes` and `test_path_fix_schema`. All runs used WSL Ubuntu, Python 3.12, on 2026-12-15, with the working tree synced while the other wave-2 sessions were still editing.

**Remaining failures. None of them comes from EG-24 or EG-25:**
- **Core, 27 failures** (26 in `test_resources_prompts.py`, 1 in `test_eg05_audit_minimisation.py`). Each one is a `resources/read` or `prompts/get` request answered `-32003 Unauthorized resource or prompt access`. That denial comes from the stop-grants session's in-progress EG-10 role-scoped resource/prompt authorisation in `proxy.py`. This change touches no resource or prompt code. The tests have to be reconciled with EG-10 before release.
- **Enterprise, 12 more failures than the baseline**, all in `test_eg10_hosted_grants.py`. The cause is the in-progress EG-10 hosted grants work: `default_policy()` and `approve(open_tools=)` have signatures that are out of step. The other 28 failures and the 42 errors match the environment-only baseline. They need a root worker, owner-controlled journals or unsafe-worker checks.

## Configuration defaults

| Setting | Default | Notes |
|---|---|---|
| `SCHEMA_PIN_MAX_AGE_SECONDS` / `security.schema_pin_max_age_seconds` | 300 | must be > 0 and ≤ 86,400; otherwise the gateway refuses to start |
| re-observation cooldown | 5 s (unchanged) | while it runs, stale high-impact calls fail closed with `schema_refresh_unavailable` |
| `MCP_UPSTREAM_STATEFUL_EXPERIMENTAL` | `false` (unchanged) | experimental; requires a session key file, MCP 2025-11-25 and enforce mode |

## Rollout

1. Ship with the 300-second default. In audit, watch the `schema_reverify` and `schema_reverify_failed` counts and the `deny_schema` records with `reason_code` `schema_refresh_unavailable` or `schema_pin_stale`.
2. Expect at most one extra `tools/list` per 5 seconds, and only while high-impact tools are in use with observations older than the maximum age. A workspace that calls write tools continuously makes about one refresh every 300 seconds.
3. Upstreams whose `tools/list` is slow or flaky now make stale high-impact calls fail instead of going ahead on an old observation. In that case raise the maximum age (up to one day), rather than disabling the check.
4. Hosted portal: no change is needed. Hosted workspaces use core defaults unless the runtime bundle sets the variable.
5. Stateful mode: no rollout. It stays off until the four real-upstream items above have evidence.

## Rollback

- To relax EG-24 without code changes, set `SCHEMA_PIN_MAX_AGE_SECONDS` up to `86400`. The check cannot be turned off; that is deliberate.
- For a code rollback, revert the files listed above. They have no schema or journal format changes. The session journal format is unchanged, so a rollback keeps existing `active`, `orphaned` and `creating` records. The older code treats all of them as before.
- After a rollback, ambiguous records written by the new in-memory path disappear on restart, as before. Journal records are unaffected.
