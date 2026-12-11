# Dedicated EvilGum staging — 17 October 2026

Account `183863150750`, region `eu-north-1`, CloudFormation stack `evilgum-staging`.

| Resource | Identifier |
|---|---|
| EC2 | `i-0cd9d294751160b6d` |
| Security group | `sg-0a18c181f872fce2f` |
| Private test artifact bucket | `evilgum-staging-183863150750-eu-north-1` |
| Instance role | `evilgum-staging-ec2-role` |

Amazon Linux 2023, t3.small, encrypted 40 GB gp3 root disk retained on termination, termination protection, IMDSv2 required, 4 GB swap. No inbound rules or SSH port. A dynamic public IPv4 provides outbound package/SSM access; no DNS change or Elastic IP was needed. This is a test runner, not a customer-facing deployment or a copy of customer data. Ongoing EC2, EBS, IPv4 and small S3 charges apply while retained/running.

The stack references an existing default subnet/VPC without changing shared networking. New resources use Project/Name `evilgum-staging`. The instance role has SSM permissions and read access to this artifact bucket only. Bucket public access is blocked, encryption enabled, and test objects expire after 30 days.

## Run tests

1. `python staging/package_tests.py` creates an allowlisted source/test archive and SHA-256 manifest in ignored `.staging-work/`.
2. Upload that archive to `s3://evilgum-staging-183863150750-eu-north-1/tests.tar.gz` using `--region eu-north-1`.
3. From WSL, run `python3 staging/dispatch.py`. It checks account, stack, instance tags, metadata protection and absence of inbound rules before sending an SSM command to the stack's instance only.
4. Read the returned command with `aws ssm get-command-invocation --region eu-north-1 --command-id COMMAND --instance-id i-0cd9d294751160b6d`.

The build downloads Python dependencies; tests run in a Docker container with `--network none`, dropped capabilities, no new privileges, resource limits, and no credentials mounted. Local loopback TCP remains available within the container. Tests cannot call external providers or production services. The build is a fresh-install compatibility check, not a locked, reproducible release build.

`staging/load_check.py` provides a separate one-minute baseline: 100 requests in ten concurrent-client waves, half approved and half denied. It uses real gateway loopback TCP but a synthetic upstream, synthetic audit and fakeredis. This does not measure real Redis, tenant fleet scale, remote provider latency or production capacity. The provisional p95 threshold is two seconds. Keep the gateway's single-worker restriction until shared-state integration is verified.

## Updates and recovery

Repeat the allowlisted build/test flow for changes. No production rollout occurs. The staging container is disposable; its synthetic state is discarded. To roll back a test version, upload the previously retained reviewed source bundle and rerun. These test artifacts are not customer database backups. Access is through SSM, never protected servers or their roles.

Do not delete the stack casually: instance/disk retention and termination protection intentionally require explicit cleanup. No scheduled stop was configured. To avoid idle compute charges, the owner can stop **only** this staging instance when testing is finished; storage charges continue.

## Boundaries and outstanding evidence

- GitHub credentials and disposable repository were deferred by the owner. Live GitHub acceptance remains pending.
- No KOMPLY or Academy commands, configuration changes or data access. Protected-instance describe snapshots are stored privately in `.staging-work/protected-before.json` and `protected-after.json`.
- No existing EvilGum production upgrade or DNS changes.
- Real distributed Redis/worker testing, long soak/node-failure drills, additional adapters and independent security review remain separate work. Passing unit/integration tests does not establish all nine phases complete.

## Verified results

Clean Linux regression: **317 passed, 4 warnings, 22.68 seconds**. The initial run exposed missing async SQLAlchemy installation support; both dependency declarations now request `sqlalchemy[asyncio]`.

Concurrent-client baseline: **100 requests over 60 seconds**, **50 approved effects**, **zero denied effects**, p95 **0.734 seconds**, maximum **0.767 seconds**. All within one worker; the synthetic provider/audit and fakeredis limits above apply. Raw SSM evidence is retained locally under ignored `.staging-work/`.
