# Phase 34 — workflow approval bypass prevention & immutable graph binding (N8N-007)

## Objective & Threat Model

In modern automation platforms (such as n8n, LangChain, Flowise, or Temporal), workflows
are structured as directed execution graphs on a visual canvas. Sensitive operations
(e.g., executing code, modifying databases, making financial transfers, or updating infrastructure)
are placed downstream of human approval nodes.

However, when an autonomous AI agent is embedded inside a workflow node, the agent
often holds internal MCP tool capabilities. During execution, the agent's internal
reasoning loop can directly invoke those sensitive tools. Because the agent executes
these calls internally, it **bypasses the workflow canvas approval node entirely**.
The visual graph shows an approval gate, but the agent executes an unmediated side effect
behind the scenes (`N8N-007`).

Phase 34 establishes cryptographic workflow context and immutable graph lineage enforcement:
1. **Execution Path Discrimination**: Distinguishes between visual workflow-node dispatches
   and direct internal-agent tool invocations.
2. **Immutable Workflow Approval Grants (`WorkflowApprovalStore`)**:
   Approval nodes issue cryptographically signed, one-time grants bound strictly to
   `(tenant, workflow_id, run_id, approval_node_id, tool, action, resource_digest, argument_digest)`.
3. **Gateway Canvas Bypass Prevention (`WorkflowApprovalGuard`)**:
   Tools designated with `require_workflow_approval` strictly reject direct agent calls
   that lack a verified workflow approval grant (`WorkflowApprovalBypassError`), failing closed.
4. **Effect-Recording Provider Verification**:
   Exercises both workflow-node and internal-agent execution paths against an out-of-band
   `EffectOracle`, proving side effects are prevented when the canvas gate is bypassed.

## Enforced Security Controls

### 1. Workflow Context & Execution Path Verification
Inbound tool calls carry workflow execution metadata:
- `x-evilgum-workflow-id`: Identifier of the workflow template.
- `x-evilgum-workflow-run-id`: Unique execution run identifier.
- `x-evilgum-execution-path`:
  - `workflow_node`: Invoked by a downstream canvas node following approval.
  - `internal_agent`: Invoked directly by an autonomous agent's internal tool loop.
- `x-evilgum-workflow-approval`: The one-time token issued by the visual approval node.

### 2. Workflow Approval Store (`WorkflowApprovalStore`)
- Durable SQLite-backed store with WAL mode.
- Records exact coordinates: `tenant`, `workflow_id`, `run_id`, `approval_node_id`,
  `tool`, `action`, `resources`, `args_digest`, `approver`, `expires_at`.
- Atomic consumption (`consume_workflow_approval`): prevents reuse, replay, and race conditions.

### 3. Workflow Approval Guard (`WorkflowApprovalGuard`)
- Enforces that tools with `require_workflow_approval: True` cannot be invoked via
  `internal_agent` execution path without a valid workflow approval token.
- Validates that the approval token matches the active `workflow_id` and `run_id`.
  Cross-run replay or forged grants fail closed with `InvalidWorkflowGrantError`.
- Emits critical security audit alerts (`workflow_approval_bypass_blocked`) on bypass attempts.

### 4. Integration with RuntimeSecurity
- Integrated into `RuntimeSecurity.before_dispatch()`.
- Evaluates workflow approval before intent reservation and upstream dispatch.

## Acceptance Criteria

1. **Internal Agent Bypass Blocked**: Direct tool calls from autonomous agents without
   workflow approval fail closed with `WorkflowApprovalBypassError`.
2. **Workflow-Node Execution Allowed**: Valid approval grants issued by canvas approval
   nodes allow downstream tool nodes to execute and commit state.
3. **Cross-Run / Mismatched Replay Prevented**: Reusing grants across different runs,
   workflows, or modified tool arguments fails closed.
4. **Effect Oracle Verification**: Verified against an out-of-band `EffectOracle` that:
   - Approved workflow-node path records destination side effects.
   - Bypassed internal-agent path records zero destination side effects.
5. **Full Regression Suite**: Passes all Phase 27–34 tests with zero regressions.
