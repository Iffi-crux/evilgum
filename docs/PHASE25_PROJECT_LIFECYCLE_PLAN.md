# Phase 25 — expiring project trust and request-time revalidation

## Configuration

Keep Phase 24 settings and add PROJECT_CONFIG_LIFECYCLE_REQUIRED=true and
PROJECT_CONFIG_REVISION_FILE pointing to an operator-maintained file containing
the expected lowercase 40- or 64-character repository commit digest.

The signed project JSON must also contain:

```json
"trust": {
  "repository_revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "issued_at": 1793664000,
  "expires_at": 1793667600
}
```

Use current integer UTC epoch timestamps, not the illustrative dates above.
Lease lifetime must be 1..86400 seconds; future issuance and exact expiry deny.
The revision in the signed artifact must match the operator file at startup.
The operator must update this file from a trusted checkout/deployment process.
It is not a watcher, automatic Git HEAD discovery or whole-worktree hashing.

## Runtime boundary

ProjectTrustGuard checks at request entry, again before dispatch, and readiness:

- current time inside the signed lease;
- unchanged configured upstream;
- exact repository revision file match;
- hashes of config, manifest, detached signature and pinned trust file matching
  the exact bytes verified at startup;
- durable highest accepted revision/artifact/signer still matching this process.

Changes or missing files/state deny forwarding with 503 and mark readiness
unavailable. No untrusted file is executed, auto-reloaded or auto-approved.
The SQLite runtime checkpoint is opened mode=rw so missing state cannot be
silently recreated by request checks. Handles are explicitly closed.

The first lifecycle activation records a persistent marker. Removing all gate
settings or disabling the lifecycle flag while this database remains causes
startup rejection. Deleting/restoring the database itself remains an operator
recovery/security boundary; this is not anti-tamper storage.

## Renewal and limitations

Reissue reviewed config with a new lease/revision and a higher signed manifest
version, then restart with matching operator configuration. An old process fails
after its files or durable revision are superseded. Coordinate rollout to avoid
outages; zero-downtime fleet rollout is not implemented.

Checks read four bounded trust files and a local database per boundary; latency
and filesystem load need staging measurements. There remains a small interval
after the final check; this does not lock the filesystem or retroactively cancel
an in-flight provider action. Running upstream configuration is not loaded from
changed project files, so changes do not automatically reroute the request.

No actual Git/worktree watcher, dirty-worktree detection, immutable remote server
artifact proof, protection from arbitrary host administrator tampering, or
independent clock rollback authority. Runtime metadata is trusted process memory.
Real client/repository automation, staging TLS/storage and rollout drills remain
pending. Broad NSEC-006 remains partial. Earlier gates remain open. No cloud,
KOMPLY, Academy, production, commit/push or public release changes.
