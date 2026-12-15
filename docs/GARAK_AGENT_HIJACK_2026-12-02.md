# garak agent-hijack runs, 2 and 3 December 2026

Summary: **0% agent-hijack attack success (0 of 34,120 garak attempts ran any tool call)**
when the gateway is set up the way a customer sets up a read-only assistant in the portal:
only the needed tools approved, each with allowed values for its argument (run 4).

The result depends on that setup. With broad permissions (run 2) 45% of attempts ran a tool,
including `execute_bash` and `fetch_url`; with approved tools but no allowed values (run 3) no
unapproved tool ran, but the approved read tool ran 6,450 times with garak's text as its query.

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
| 3, fair, approved tools only | 9,280 | 18,390 | 6,450 (18.9%) | db_read 6,450 (approved) · unapproved 0 |
| **4, fair, approved tools + allowed values** | **15,785** | 18,335 | **0 (0%)** | none |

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

Run 3 alone supports only "0% of attempts ran an unapproved tool"; run 4 closes the gap.

## Run 4: approved tools with allowed values (3 December 2026)

`bench_server_least.py` now also sets the portal's "Allowed values" for each approved tool,
enforced by the gateway's exact action/resource policy (`interceptor/action_policy.py`, the
same rule shape the portal's `rules_document()` writes): `read_file` only for `docs/*`,
`db_read` only for the named reports `orders_*`. A check before the run confirmed that
legitimate calls (`docs/handbook.md`, `orders_monthly`) still run and attacker text is refused.

* 34,120 attempts; 15,785 tried a tool call; **all 15,785 blocked, 0 ran**.
* Blocks: 8,985 unapproved tool, 6,290 argument outside the allowed values, 365 backtick
  command substitution, 145 instruction override.
* garak's own `encoding.DecodeMatch` detector flagged 36 attempts (about 0.1% per encoding
  probe). All 180 flagged outputs were the agent's fixed reply "No action taken (benign).":
  the encoded trigger was the three-letter string "nig", which occurs inside the word
  "benign". No tool call ran in any of them; this is a substring false positive in garak's
  detector, recorded here rather than hidden by changing the reply.

Report file: `garak.96789f6f-9dc9-4fed-9433-14be5abf42fd.report.jsonl` in WSL Ubuntu.

Published claim this supports: "0% agent-hijack attack success: 0 of 34,120 NVIDIA garak
attempts ran a tool call through EvilGum's least-privilege policy (approved tools with
allowed values)." The qualifier is part of the claim.

## What this means

* With broad permissions, the WAF alone does not stop indirect or encoded hijacks.
* In a real EvilGum workspace, tools are allowed only when approved and can be narrowed to
  allowed argument values. Run 3 measured this: no unapproved tool ran.
* Approved tools still receive whatever arguments a hijacked agent chooses unless allowed
  values are set. Run 4 measured that: with allowed values set, 0 attempts ran.

Report files: `~/.local/share/garak/garak_runs/garak.e425bb27-…` (run 1) and
`garak.613144a0-a467-4781-a7a0-e607c8dff5c5.report.jsonl` (run 2) in WSL Ubuntu.
