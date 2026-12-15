# Phase 11 verification — staging pending

The supported GitHub Issues adapter now requires gateway-signed, short-lived,
one-use proofs in its standalone deployment profile. Proofs bind tenant, agent,
tool, action, arguments, resources, provider and accepted policy version. The
adapter receives only public verification keys. It reserves each proof durably
before a provider call and rechecks expiry before execution in the worker.

## Evidence available

- Full local regression: **674 passed, 0 failed, 0 errors, 0 skipped** in
  66.273 seconds, from `.staging-work/phase11-local-results.xml`.
- Tests cover a legitimate gateway/adapter flow with signed receipt checks;
  malformed, altered, wrong-tenant, wrong-policy and expired proofs; concurrent
  replay, persistent replay rejection after reopening storage, ambiguous write
  failure without retry, and failure of the replay store.
- A read proof cannot authorize a subsequent write. Unsupported shell tools are
  rejected; this is not an operating-system sandbox for arbitrary agents.
- Staging bundle SHA-256:
  `de492f8f3e84c70eb0e9ab82f79fc1557046f4f97304fe7f44415e1ed8a8837a`.
- Staging regression was submitted as SSM command
  `0d2a9e6c-e9e3-4db9-abbf-24e381d7f8b2` to
  `i-0cd9d294751160b6d` only. **Its result has not been retrieved.**
- The new real-HTTPS, separate adapter process, independent provider-effect,
  process-kill/restart and storage-failure test is prepared in
  `staging/mediation_boundary_checks.py`. **It has not been run on staging.**

## Current blocker and resumption

The local Ubuntu WSL runtime returned `Wsl/Service/0x8007274c`, including for
`wsl.exe -d Ubuntu -- /bin/true`. This occurs before AWS CLI runs. AWS credentials
are in WSL; there is no native Windows AWS credentials file or AWS CLI available.
This is not evidence of an AWS outage or a failed staging test. Do not restart
any EC2 instance to resolve a local WSL problem.

When Ubuntu is available, from this repository in WSL:

```sh
AWS_PROFILE=faseel-prod python3 staging/phase11_ops.py capture --suite regression --command 0d2a9e6c-e9e3-4db9-abbf-24e381d7f8b2
```

If AWS reports success and the output confirms all expected regressions passed,
run `AWS_PROFILE=faseel-prod python3 staging/dispatch.py --suite dns-boundary`.
Capture its returned command ID using `phase11_ops.py capture --suite boundary`.
The suite includes the previous 19 network/storage checks and the new mediation
scenario. Inspect failures, repair only this scope, rerun affected checks, and
record results before declaring the supported boundary verified on staging.

## Claims and deployment limits

Phase 11 is implemented and locally verified, **not complete at the plan's
staging acceptance gate**. Atlas MCP-013 remains partial: direct possession of
provider credentials, arbitrary external execution and compromised hosts are
outside this adapter guarantee. Provider credentials must remain adapter-only.
There is no real GitHub-provider validation in this new staging scenario; it
uses a synthetic provider with real HTTPS and independent effect recording.

The factory's public-key configuration replaces the former shared-secret-only
configuration and needs a coordinated gateway/adapter migration. See
`PHASE11_MEDIATION_RUNBOOK.md`. No production deployment or public release was
performed. KOMPLY, Academy and other EC2 instances were not accessed or changed.

Phase 10 remains failed. The latest disclosed development experiment detected
57/142 attacks, falsely flagged 1/40 benign cases and took p95 332.52 ms; it fails
the fixed recall and latency targets. Its classifier remains outside the live
gateway. Phase 11 work does not convert that failure into a pass.
