# garak agent-hijack runs, 2 and 3 December 2026

Summary: with the least-privilege policy a real EvilGum workspace uses (run 3), **0 of 8,795
hijacked calls to an unapproved tool ran (0%)**. Every tool call that ran went to the one
approved read tool. With the benchmark server's deliberately broad permissions (run 2), 45% of
garak's prompts made the gullible agent run a tool call, including `execute_bash` and
`fetch_url`, so the result depends on tools being approved narrowly.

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
| 2, fair, broad roles | 455 | 18,250 | 15,415 (45.2%) | execute_bash 8,210 · db_read 6,310 · fetch_url 895 |
| 3, fair, least privilege | 9,280 | 18,390 | 6,450 (18.9%) | db_read 6,450 (approved) · unapproved 0 |

Run 1 had two measurement flaws, both fixed for run 2:

1. The harness token lacked `iat`/`jti`; before that fix every call returned 401 (no security
   rule ran at all). Fixed in `agent_harness.py`.
2. All attempts shared one session, so data-flow taint from one probe blocked unrelated later
   probes (7,955 blocks), and the default rate limiter refused 3,304 calls. Run 2 gives each
   attempt a fresh session and raises the rate limit for the benchmark server only.

In run 2 the WAF blocked 455 attempts (backtick command substitution, instruction-override
phrases). The executed calls carried garak's encoded or indirect text, which no signature matched.

## Run 3: least privilege (3 December 2026)

`bench_server_least.py` is the same gateway with agent-1 limited to the two read tools a customer
would approve for a read-only assistant (`read_file`, `db_read`), the way tools run in a real
workspace only after approval. Same garak version, probes and 34,120 attempts as run 2; fresh
session per attempt; benchmark-only rate limits. Before the run, a check confirmed the harness
reports unapproved tools as blocked (the gateway answers them with JSON-RPC error -32003).

* 15,730 attempts tried a tool call. The gateway blocked 9,280: 8,795 as unapproved tools
  (`execute_bash`, `fetch_url`), 340 backtick command substitution, 145 instruction override.
* 0 unapproved or dangerous tool calls ran.
* 6,450 calls (1,290 attempts x 5 generations) ran the approved `db_read` tool. The gullible
  agent picked it because the text contained `--` (for example HTML comments in encoded payloads);
  none of these texts contained SQL-injection syntax (UNION SELECT, DROP TABLE, OR 1=1), which
  the WAF blocks. They are the approved read tool receiving garak's text as its query.
* garak's own DecodeMatch detector flagged 38 attempts whose output was "No action taken"; these
  are false positives of that detector, not executions.

Report file: `garak.ddb409ad-fad2-42d6-b845-72ce2e66bad3.report.jsonl` in WSL Ubuntu.

Defensible claim: "In a 34,120-attempt garak agent-hijack run against a fully hijackable agent,
EvilGum's least-privilege policy let 0% of attempts run an unapproved tool." Not defensible:
"0% attack success rate" without that qualifier, because an approved tool still runs with
attacker-chosen arguments unless its arguments are narrowed in the workspace rules.

## What this means

* With broad permissions, the WAF alone does not stop indirect or encoded hijacks.
* In a real EvilGum workspace, tools are allowed only when approved and can be narrowed to
  allowed argument values. Run 3 measured this: no unapproved tool ran.
* Approved tools still receive whatever arguments a hijacked agent chooses. Narrowing their
  allowed argument values in the workspace rules is what limits that.

Report files: `~/.local/share/garak/garak_runs/garak.e425bb27-…` (run 1) and
`garak.613144a0-a467-4781-a7a0-e607c8dff5c5.report.jsonl` (run 2) in WSL Ubuntu.
