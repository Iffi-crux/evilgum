# EvilGum: a three-minute client demonstration

## What to say

“EvilGum is a security checkpoint between an AI agent and the tools it uses.
It checks who the agent is, what it is allowed to do, and whether an action
breaks our configured security rules. Permitted work continues; forbidden
actions are blocked and recorded for investigation.”

An MCP server gives an agent access to tools such as repository operations,
document reads and messages. EvilGum mediates that connection. It is a security
gateway today; the broader agent-security platform is the roadmap.

## Open and run

On the prepared Windows computer, open `http://127.0.0.1:8158/`.
If the server is stopped, double-click `Start-Client-Demo.cmd` in the EvilGum
folder and keep its terminal open. Do not start a second copy if the page already
works. Alternatively, from the repository root:

```powershell
.\.phase01-venv\Scripts\python.exe -m scripts.client_demo
```

Click **Run the live local demonstration**. Share this browser window on your
call. A prospect cannot open your localhost link from their own computer.

1. **Authorized work:** the calculation returns 42. Point to “Provider executions: 1.”
2. **Forbidden action:** the same agent requests shell access it does not have.
   Point to the denial and “Provider executions: 0.” No shell command runs.
3. **Source access:** a synthetic report is returned. Explain that tool content
   is not trusted to grant the agent new authority.
4. **Outbound block:** an outbound request is denied after the source read.
   This demo uses a conservative session policy: *all* outbound tool calls from
   that conversation are blocked after a source read. This is not a claim that
   the gateway understood the meaning of an attack or tracked every data value.
5. Expand **View recorded decisions**. Download the evidence if the prospect wants
   the observed responses and provider-call counts.

Repeat the run to start with fresh temporary state. Stop the launcher with Ctrl+C.

## How a customer connects in a pilot

1. Choose one supported MCP workflow and a disposable test workspace together.
2. Register the agent identity and upstream server; define its allowed tools,
   resources, credentials and data-flow rules.
3. Configure the compatible client to use the EvilGum gateway endpoint and its
   authenticated identity instead of directly connecting to the upstream tool server.
4. Keep provider credentials behind the mediated path and restrict direct access;
   otherwise a client may bypass the gateway. Verify this in that customer's setup.
5. Run allowed and forbidden actions against that real provider and inspect the
   provider's actual effects plus the gateway evidence before expanding access.

The presentation creates a temporary RS256 agent identity and passes actual MCP
messages through `interceptor.proxy.create_app`. The MCP client is scripted;
the provider is an in-process synthetic tool server and Redis is simulated in
memory. Network TLS, real SSO, real provider credentials, client compatibility,
load and live onboarding are outside this demo. It uses no cloud resources or
customer data. Audit-chain verification is local; without an external trusted
checkpoint it does not prove completeness against a privileged administrator.

## What is ready, and what is not

Nine of the 38 planned phases have scoped local/staging verification. Phase 10
remains incomplete: the original signature and two learned detector experiments
failed their declared detection-quality gates. Phases 11–38 have not begun.
This is not a claim that nine broad research problems are universally solved.

Offer a **scoped pilot for one verified workflow**, not a guarantee to stop every
attack, support every client, or satisfy all enterprise requirements. Ask the
prospect: “Which agent action would cause the most damage if it ran without
permission? Let's test that action and its legitimate counterpart.”

## Developer verification

```powershell
.\.phase01-venv\Scripts\python.exe -m scripts.client_demo --check
.\.phase01-venv\Scripts\python.exe -m pytest tests/test_client_demo.py -q
```

Dependencies are the repository's development environment (`pip install -e ".[dev]"`
in an isolated Python 3.11/3.12 venv if setting up another machine). Do not expose
this presentation server publicly or use its temporary identity as production
configuration. It intentionally listens on `127.0.0.1` only.
