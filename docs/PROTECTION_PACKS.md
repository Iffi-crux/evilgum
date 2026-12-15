# Protection packs: workflow approval and Kubernetes redaction

Both packs are off by default. Enable them in the gateway `config.yaml`:

```yaml
protections:
  workflow_approval:    {tools: [deploy_service]}          # N8N-007
  kubernetes_redaction: {tools: [kubectl_get, pod_logs]}   # KUBERNETES-005
```

The gateway refuses to start on a malformed pack (unknown key, empty or
duplicate tool list, invalid tool name) or on a pack naming a tool without an
approved schema pin. An action-policy binding may also set
`"require_workflow_approval": true`; such a binding needs
`RUNTIME_SECURITY_ENABLED=true`, like the other guarded keys. Unknown binding
keys are rejected when the policy loads.

## Workflow approval (n8n or any orchestrator)

Every call of a protected tool needs a one-time grant. Your approval node calls
the gateway as an operator (a token with the admin scope, same tenant as the
agent) after a person approved the step:

```http
POST /admin/security/workflow-approvals
Authorization: Bearer <operator token>
Content-Type: application/json

{"workflow_id": "wf-42", "run_id": "{{$execution.id}}", "node_id": "approve-deploy",
 "tool": "deploy_service", "arguments": {"service": "api", "version": "1.4.2"},
 "ttl_seconds": 300}
```

The reply is `{"grant_id", "token", "action", "expires_at", "resource_digest",
"argument_digest", ...}` with `Cache-Control: no-store`. The grant binds tenant,
workflow, run, approval node, tool, action, resources and the exact arguments.
For a policy-bound tool, action and resources are those the action policy
extracts; otherwise the action is `tools/call` and the resource is the tool.

The downstream tool node then sends the MCP call with:

```
x-evilgum-workflow-id: wf-42
x-evilgum-workflow-run-id: <same run id>
x-evilgum-workflow-node-id: approve-deploy
x-evilgum-workflow-approval: <token>
```

The call is denied (never forwarded) without a grant, with a grant for another
run, node or argument set, after expiry, or on replay. A call marked
`x-evilgum-execution-path: internal_agent` without a grant is audited as a
blocked bypass. Grants only work with single (non-batch) MCP calls.
`GET /admin/security/workflow-approvals/{grant_id}` shows a grant's status.

## Kubernetes redaction

For the listed tools the gateway scrubs Secret `data`/`stringData` (JSON or
YAML manifests, including `last-applied-configuration`), credential-named
container environment values, PEM private keys, bearer tokens, authorization
headers, URI credentials and `NAME=value` credential assignments from the reply.
This happens immediately after the upstream reply, before taint capture, output
provenance, DLP and the response to the agent. Requests for raw or decoded
secrets (`raw`, `decode`, `unredacted`, `view_raw`) are refused. If redaction
fails, the reply is withheld (the tool may already have run; do not retry
automatically).
