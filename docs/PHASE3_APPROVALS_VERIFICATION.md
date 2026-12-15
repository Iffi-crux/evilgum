# Phase 3 verification — approvals and containment

Status: implemented and verified locally; not deployed.

Approvals are durable SQLite records bound to tenant, agent, tool, action, named resources, a canonical argument digest, approver, and expiry. Tokens are random and stored only as hashes. Consumption uses an immediate transaction and is one-time. Manual approval revocation and tenant-scoped emergency agent/tool revocation are enforced before consumption.

Local acceptance covers success-once, replay, every changed coordinate, changed arguments, expiry, manual revocation, emergency agent/tool revocation, and absence of plaintext tokens from the database.
