# Phase 3 — enterprise audit and governance

## Solved property

An authenticated tenant administrator can export only that tenant's audit
records as an Ed25519-signed evidence package. The package commits to the
verified source-chain head and record count, supports bounded pagination and
outcome filtering, carries a retention deadline, and is published through a
sink that fails closed. Evidence stored in S3 is accepted only when encryption
and Compliance Object Lock can be independently read back and verified.

## Verification

- Focused audit/governance suite: **27 passed**.
- Complete local regression: **361 passed**, 119 warnings, 54.58 seconds.
- Dedicated Linux staging: **361 passed**, 4 warnings, 27.95 seconds.
- Staging SSM command: `db30bb9a-f01b-462a-a54d-36ef4271251c`.
- Immutable evidence stack: `evilgum-phase03-audit-staging`.
- Bucket: `evilgum-audit-evidence-staging-183863150750-eu-north-1`.
- Synthetic evidence version: `9VV0iv3Dw7A7YcNYb6wH2H81zNdOrKfb`.
- Encryption: AES-256.
- Object lock: COMPLIANCE through `2026-11-20T00:00:00Z`.
- Direct deletion attempt: rejected by AWS with `AccessDenied` because the
  evidence version is protected by Object Lock.

Read-only EC2 before/after snapshots matched. KOMPLY, Academy and EvilGum
production were not modified. This work supplies security audit evidence; it
does not itself award SOC 2 or another external certification.
