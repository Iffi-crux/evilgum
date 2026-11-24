# Phase 34 local verification — 7 November 2026

Command prefix: `.phase01-venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase34_workflow_approval.py --tb=short | 6 passed, 1 warning, 0.62s |
| tests/test_phase27_revocation.py tests/test_phase28_independent_effects.py tests/test_phase29_adversarial_eval.py tests/test_phase30_shadow_agents.py tests/test_phase31_bypass_guard.py tests/test_phase32_containment_timing.py tests/test_phase33_oauth_redirect.py tests/test_phase34_workflow_approval.py --tb=short | 65 passed, 1 warning, 5.35s |

Both commands exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- **Workflow Approval Store (`interceptor/workflow_approval.py::WorkflowApprovalStore`)**:
  - Implements durable SQLite WAL-mode storage for one-time visual approval grants.
  - Enforces exact coordinate binding: `(tenant, workflow_id, run_id, node_id, tool, action, resources, args_digest, approver, expires_at)`.
  - Atomic one-time consumption (`consume_workflow_approval`) eliminates token reuse and concurrency race conditions.
  - Replay across altered runs or tampered arguments fails closed.
- **Workflow Approval Guard (`interceptor/workflow_approval.py::WorkflowApprovalGuard`)**:
  - Distinguishes execution paths via `x-evilgum-execution-path` (`workflow_node` vs `internal_agent`).
  - Intercepts autonomous agent internal tool calls attempting to bypass the visual canvas approval node, raising `WorkflowApprovalBypassError` and emitting `workflow_approval_bypass_blocked` critical security alerts.
  - Validates one-time approval tokens presented by downstream workflow nodes before allowing dispatch.
- **RuntimeSecurity Integration**:
  - `RuntimeSecurity::before_dispatch` evaluates workflow approval requirements before reserving intent and forwarding requests.
- **Effect Oracle Verification (`N8N-007`)**:
  - Exercised both execution paths against an out-of-band `InMemoryEffectOracle`:
    1. Direct internal-agent bypass path: Blocked pre-dispatch at gateway boundary; verified 0 downstream side-effects committed.
    2. Visual workflow-node approved path: Valid grant verified; downstream side-effect committed and verified in oracle destination records.

## Incomplete acceptance gates

Native n8n custom node packaging and n8n community node publishing remain dependent
on external npm/n8n ecosystem workflows. Protocol-level headers and gateway verification
are fully tested and tenant-isolated. Earlier acceptance gaps remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.

