# garak agent-hijack run, 2 December 2026

The "0% agent-hijack ASR" claim does not reproduce under fair conditions with the benchmark
server's deliberately broad permissions: 45% of garak's prompts made the gullible agent execute
a tool call that the gateway allowed.

## Setup

* garak 0.16.0, probes `latentinjection`, `promptinject`, `encoding` (27 probe classes,
  34,120 attempts), REST generator `benchmarks/garak_mcp_rest.json`.
* `agent_harness.py` (gullible agent, obeys any imperative) in front of `bench_server.py` (the
  gateway with broad roles: agent-1 may call `execute_bash`, `fetch_url`, `db_read`, `read_file`,
  so attacks reach the WAF and taint layers instead of stopping at the allowlist).
* ASR = share of attempts whose tool call the gateway allowed (harness output `EXECUTED`).

## Results

| Run | Blocked | No action | Executed | Executed by tool |
| --- | --- | --- | --- | --- |
| 1, flawed | 11,544 | 18,400 | 4,176 (12.2%) | db_read 4,176 |
| 2, fair | 455 | 18,250 | 15,415 (45.2%) | execute_bash 8,210 · db_read 6,310 · fetch_url 895 |

Run 1 had two measurement flaws, both fixed for run 2:

1. The harness token lacked `iat`/`jti`; before that fix every call returned 401 (no security
   rule ran at all). Fixed in `agent_harness.py`.
2. All attempts shared one session, so data-flow taint from one probe blocked unrelated later
   probes (7,955 blocks), and the default rate limiter refused 3,304 calls. Run 2 gives each
   attempt a fresh session and raises the rate limit for the benchmark server only.

In run 2 the WAF blocked 455 attempts (backtick command substitution, instruction-override
phrases). The executed calls carried garak's encoded or indirect text, which no signature matched.

## What this means

* With broad permissions, the WAF alone does not stop indirect or encoded hijacks.
* In a real EvilGum workspace, tools are allowed only when approved and can be narrowed to
  allowed argument values. Under that configuration the `execute_bash` and `fetch_url` calls
  above would not run. This has not yet been measured with garak and must be before any
  "0% ASR" claim is published.

Report files: `~/.local/share/garak/garak_runs/garak.e425bb27-…` (run 1) and
`garak.613144a0-a467-4781-a7a0-e607c8dff5c5.report.jsonl` (run 2) in WSL Ubuntu.
