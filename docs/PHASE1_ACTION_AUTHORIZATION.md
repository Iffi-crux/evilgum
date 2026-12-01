# Phase 1 verification — exact action/resource authorization

Status: implemented and verified locally on 17 October 2026. Not deployed.

## Behavior

Tool-name RBAC remains the first gate. When `ACTION_POLICY_PATH` points to an enabled policy, EvilGum then extracts a provider-neutral action and named resource coordinates from the tool arguments. It permits the call only when tenant, agent, tool, action, and every named resource match an allow rule. Explicit deny rules take precedence.

Missing bindings, malformed arguments, missing fields, unknown tools, unmatched tenants/agents/actions/resources, and invalid policy documents fail closed. Audit detail contains the action, named resource coordinates, policy version, and reason; it does not copy full arguments.

## Rollout controls

- `ACTION_POLICY_PATH`: reviewed JSON policy file.
- `ACTION_POLICY_REQUIRED=true`: refuse startup if the path is absent or the loaded policy is disabled.
- With no path, the action layer is disabled so existing local configurations continue to work. A production rollout must set both variables after every used tool has a reviewed binding.

The example at `examples/action-policy.json` is synthetic. It is not a customer policy.

## Local verification

Command:

```text
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -q tests/test_action_policy.py
```

Cases:

- legitimate exact action/resource grant succeeds and reaches a synthetic ledger;
- wrong tenant and wrong agent are denied before the ledger;
- ungranted action, owner, and repository are denied;
- explicit delete deny wins;
- missing or malformed coordinates are denied;
- unknown tools are denied while the engine is enabled;
- full tool arguments are absent from audit detail;
- invalid policies are rejected;
- disabled mode preserves the deliberate migration path.

Result: 15 passed. This proves the local policy engine behavior. It does not prove a provider adapter, live customer workflow, deployment, or universal agent-framework coverage.

## Remaining Phase 1 work before deployment

1. Define a reviewed binding and least-privilege rules for the first real customer workflow.
2. Run that provider through a disposable mock or test account and record attempted/completed side effects.
3. Verify gateway audit events contain the correct policy coordinates without sensitive arguments.
4. Set the policy as required in the deployment candidate and run the full supported MCP compatibility suite in an environment where loopback sockets work.

