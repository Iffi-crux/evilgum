# RedThreadSec meeting — live EvilGum demo

## Before the call

1. Confirm the Kali files `~/.config/evilgum-demo/github-read` and
   `github-write` contain distinct, valid tokens with mode 600.
2. Confirm the AWS profile `faseel-prod` can access account 183863150750 and
   that the EvilGum staging instance is running.
3. Open `http://127.0.0.1:8148/` on this computer. If the page is not running,
   double-click `Start-EvilGum-Meeting-Demo.cmd` in the EvilGum folder and keep
   its command window open.
   Share the browser window in the meeting; localhost is not a link attendees
   can open from their computers.
4. Test **Read issues** before the call. Each button triggers a temporary,
   isolated run on staging and can take a minute or more. Keep a screenshot or
   issue #8 available as a fallback if AWS, GitHub, WSL or network access fails.

## The story

“AI agents can use powerful tools. We place EvilGum between the agent and its
MCP tool server so the agent's tool calls can be checked before execution.”

Point to the flow: **MCP client → EvilGum → GitHub adapter → private test
repository**. The MCP SDK and GitHub API calls are real. This presentation
uses an isolated staging gateway, temporary test identity, simulated Redis and
in-memory audit. The GitHub adapter holds separate restricted read and write
tokens; the MCP client does not receive them.

1. Click **Run allowed read**. “This agent is permitted to list issues; the
   gateway forwards the request and GitHub responds.”
2. Click **Run blocked write**. “Creating an issue needs approval. This request
   has none, so EvilGum denies it. The test also checks GitHub for a matching
   issue and reports zero.”
3. Click **Create approved test issue**. “This click generates a one-use
   approval bound to the exact action and arguments. The gateway authorizes the
   request; the adapter verifies its signed intent and writes to GitHub.” Open
   the returned GitHub issue link to show the independently observed effect.

The button issues the approval for this demonstration; it is not a demo of a
separate approver signing in. Each approved click creates a **new** test issue.
Do not retry if the result is uncertain: check GitHub first.

## Questions to prepare for

- **Can the agent bypass the gateway?** “It can if it independently holds a
  provider credential or has another path. In a deployment we must keep those
  credentials and network access behind the adapter and verify the boundary.”
- **Does it stop every prompt injection?** “No. We enforce configured identity,
  action and approval rules. Our separate detection-quality gate has not passed.”
- **What happens after a timeout?** “The action may already have happened. We
  report an uncertain outcome and reconcile with the provider before retrying.”
- **Is this production-ready for every client?** “This is a scoped staging
  demonstration. Real client compatibility, operational deployment, isolation
  and independent review need verification for each deployment.”
- **What's the distinction from a generic proxy?** “We check exact action and
  resource permissions, enforce one-use approvals, bind a short-lived signed
  intent to the adapter, and can inspect the actual provider effect. Which
  controls work for a customer depends on that customer's integration.”

The command-line demo uses staging test fixtures, not the production factory;
its audit event count is in-memory and is not a durable operator-console demo.
Do not claim all 38 planned problems or all enterprise features are complete.

## Verified on 29 October 2026

All three presentation-page actions were invoked and passed against the staging
EC2 and the real private GitHub repository. The approved action created and
independently found issue #8. The blocked action found zero matching issues.
The page is local and launches disposable staging runs; it is not a public SaaS
endpoint. Temporary cloud token objects are removed after each completed run.
