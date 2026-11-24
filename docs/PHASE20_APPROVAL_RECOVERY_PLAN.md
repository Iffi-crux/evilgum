# Phase 20 — durable approval recovery, local increment

## Implemented boundary

The existing SQLite approval store already provides WAL, FULL synchronous
writes, exact coordinates, expiry, revocation and serialized one-time use.
This increment adds recovery of a lost token for a **known approval ID** and
an operator status query; it does not introduce a second grant.

- `GET /admin/security/approvals/{approval_id}` returns tenant-scoped advisory
  status (pending, consumed, expired or revoked), agent/tool and expiry.
  No token, token hash, arguments or resource values are returned.
- `POST /admin/security/approvals/{approval_id}/recover` accepts exactly agent,
  tool and arguments. The existing admin guard requires authenticated mcp.admin
  access. Current action policy is checked, and a successful audit append is
  required before mutation.
- `ApprovalStore.recover` serializes with consumption using BEGIN IMMEDIATE.
  It checks exact tenant/agent/tool/action/resources/argument digest, expiry,
  consumed/revoked flags and emergency containment. It replaces only the token
  hash and preserves the grant ID and original expiry. The old token stops
  working atomically. Raw tokens are not persisted or audited.
- Expiry at consumption is now checked after the write lock is acquired, so
  queueing on the database cannot extend an approval lifetime.
- Store-level TTL validation now rejects booleans/fractional values as well as
  durations outside 1..3600 seconds.

## Operator recovery procedure

1. Inspect status using the known ID. This is advisory, not permission to execute.
2. If pending and the token was lost, submit the original exact action to recover.
3. Deliver the replacement token through the existing private mechanism; do not
   log it. Its expiry is unchanged. A concurrent recovery can invalidate it again.
4. If consumed, expired or revoked, recovery is denied. Do not automatically issue
   another approval or repeat a tool action. Reconcile any uncertain provider effect.
5. On a storage/audit outage, deny the operation. Recovery never auto-approves work
   merely because an operator is unavailable.

If recovery commits but the HTTP response is lost, an authorized operator can
repeat recovery while still pending; this rotates again and creates no additional
usable grant. If the entire initial issuance response (including ID) is lost,
this API does not provide grant discovery; an operator must use existing private
records. There is no new approval inbox, notification service or escalation rota.

## Verification and open gates

Tests cover reload, exact expiry, coordinate/tenant separation, current-policy
denial, emergency revocation, audit/storage failure, concurrent consumption and
rotation, and use of the recovered token through /mcp with effect counting.

Only same-host durable SQLite recovery is covered. No network-filesystem SQLite,
multi-host database failover, quorum, automatic leader election, restore of old
backups, clock rollback tolerance or operational uptime SLA is claimed. An old
database snapshot can resurrect consumed grants; restore must require separate
credential/approval invalidation planning, not blind reuse.

Staging TLS/storage/restart drills, production HA design and operator availability
procedures remain pending. Broad GOV-010 acceptance is not complete. Earlier
phase gates remain open. No cloud, KOMPLY or Academy changes or public release.
