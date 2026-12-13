# High availability, safe rollout & observability

EvilGum sits in the request path of every agent tool call, so it must not be a
single point of failure, must be turn-on-able without breaking traffic, and must
be observable. This is how.

## 1. Horizontal scaling: not yet (one process per workspace)

Correction (13 December 2026): earlier versions of this page said replicas are
stateless and share taint state in Redis. That is only true of the in-memory
development engine. The production gateway keeps durable security state (taint,
approvals, inventory, identity) in a local SQLite database that one process
locks (`SingleWorkerLock`), and its audit is a single hash chain. So today:

- **Production runs one gateway process per workspace.** A restart is an outage
  for that workspace; Redis is only the rate limiter.
- `docker-compose.ha.yml` is an **experimental** multi-replica topology for
  availability tests in **shadow** mode. nginx pins each bearer token to one
  replica (consistent hash). If a replica dies, its sessions' taint is lost,
  which is fail-open for data-flow control, so do not use it to enforce.
- Each replica writes its **own** audit chain in its own data directory (a
  shared file would fork the chain). Forward every replica's audit to your SIEM
  with the `AuditLog` `forward` hook.

Real HA needs the durable state in a shared, replicated store (Postgres or a
Redis cluster with fencing) and the audit chain in a replicated log; that is on
the roadmap, not in this release.

## 2. Readiness & liveness

| Endpoint | Purpose | Behaviour |
|---|---|---|
| `GET /healthz` | Liveness | 200 as long as the process serves. Touches nothing. Restart the container if it fails. |
| `GET /readyz` | Readiness | 200 only if Redis is reachable. **Pull the replica from the LB** when it returns 503 — it can't enforce correctly without shared state. |

nginx (`deploy/nginx-ha.conf`) pins each token to a replica and ejects a replica after
2 failures. Kubernetes users: wire `/healthz` to `livenessProbe` and `/readyz`
to `readinessProbe`.

## 3. Safe rollout — shadow mode

Never turn a firewall to full-enforce on live traffic blind. `GATEWAY_ENFORCEMENT_MODE`:

- **`shadow`** — every control runs and records what it *would* block
  (`would_deny_rbac`, `would_deny_taint`, …) in the audit log and in
  `evilgum_would_block_total`, but the call is **forwarded**. Run here for a
  week, read the would-blocks, fix the false positives.
- **`enforce`** — the default. Denials actually block.
- **`off`** — transparent passthrough, no checks. An incident escape hatch to
  isolate the gateway; not a normal operating mode.

Recommended path: deploy in `shadow` → tune policy from the would-block report →
flip to `enforce`.

## 4. Metrics

`GET /metrics` exposes Prometheus text (scrape it **in-mesh only** — the LB
returns 404 for `/metrics` at the edge):

| Metric | Meaning |
|---|---|
| `evilgum_requests_total` | requests processed |
| `evilgum_decisions_total{outcome}` | decisions by outcome (`allow`, `deny_rbac`, `would_deny_taint`, …) |
| `evilgum_allowed_total` / `evilgum_blocked_total` / `evilgum_would_block_total` | rolled-up counters |
| `evilgum_request_latency_seconds` | latency histogram |
| `evilgum_up`, `evilgum_uptime_seconds` | liveness gauge |

Per-tenant and per-agent breakdowns are deliberately **not** Prometheus labels
(cardinality). They live in the audit log and the enterprise admin dashboard.

### Alerts worth setting

- `rate(evilgum_blocked_total[5m])` spiking → an agent under attack or a broken policy.
- `evilgum_would_block_total` rising in shadow → policy not ready to enforce yet.
- `up == 0` or `/readyz` failing → replica down; the LB should already have ejected it.
