# Phase 13 — MCP-015 controlled audit/enforce transitions

Add an optional, sticky signed-mode profile to the actual application factory.
Its Ed25519-signed document binds deployment, environment, mode, configuration
digest, monotonic revision, predecessor digest, expiry and reason. Every new
revision needs a durable audit event. Startup rejects unsigned changes, altered
configuration, rollback, same-revision substitution and wrong deployment.

Changes happen by a coordinated restart, not a public HTTP mode toggle. Existing
workers check their pinned revision and configuration on each request and become
unready if replaced, expired or inconsistent. There is no silent fallback to
shadow/off when verification or storage fails. Signed shadow is permitted only
in a non-production environment without guarded runtime or output protection;
an explicit signed relaxation acknowledgement is required. Off is excluded.

Tests must exercise real dispatch before and after transitions, audit/storage
failures, restart and expiry. Full local regression follows Phase 12's full local
regression. Staging remains skipped by user instruction; production, KOMPLY and
Academy are outside this task. This does not claim customer shadow-pilot results,
distributed zero-downtime switching, or full signed deployment attestation.
