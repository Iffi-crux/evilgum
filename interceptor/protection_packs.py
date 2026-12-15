"""Opt-in gateway protection packs, configured in config.yaml.

    protections:
      workflow_approval:    {tools: [deploy_service]}     # N8N-007
      kubernetes_redaction: {tools: [get_secret, logs]}   # KUBERNETES-005

Both packs are off unless present. A pack is parsed strictly and the gateway
refuses to start on a malformed one, or on a pack naming a tool that has no
approved schema pin. Workflow approval requires a one-time grant issued through
POST /admin/security/workflow-approvals for each call of a listed tool (and of
any action-policy binding with require_workflow_approval). Kubernetes redaction
scrubs Secret data, credential environment values, private keys, bearer tokens,
authorization headers and URI credentials from a listed tool's reply before the
gateway records taint, provenance or returns anything to the agent.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

PACK_KEYS = ("workflow_approval", "kubernetes_redaction")
MAX_PACK_TOOLS = 100
_TOOL = re.compile(r"[A-Za-z0-9_.-]{1,128}")


class ProtectionPackError(ValueError):
    """Malformed protection pack configuration."""


class ProtectionDenied(ValueError):
    """A protection pack refused a tool call (never forwarded)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def parse_protections(raw: Any) -> Dict[str, Dict[str, List[str]]]:
    """Canonical pack document; {} when no pack is enabled. Raises when malformed."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping) or any(not isinstance(key, str) for key in raw) or set(raw) - set(PACK_KEYS):
        raise ProtectionPackError("protections accepts only: " + ", ".join(PACK_KEYS))
    document: Dict[str, Dict[str, List[str]]] = {}
    for key in PACK_KEYS:
        if key not in raw:
            continue
        section = raw[key]
        if not isinstance(section, Mapping) or set(section) != {"tools"}:
            raise ProtectionPackError(f"protections.{key} requires exactly a 'tools' list")
        tools = section["tools"]
        if (not isinstance(tools, list) or not 1 <= len(tools) <= MAX_PACK_TOOLS
                or any(not isinstance(tool, str) or not _TOOL.fullmatch(tool) for tool in tools)
                or len(set(tools)) != len(tools)):
            raise ProtectionPackError(
                f"protections.{key}.tools must list 1..{MAX_PACK_TOOLS} distinct tool names")
        document[key] = {"tools": sorted(tools)}
    return document


class KubernetesRedaction:
    """KUBERNETES-005 on the gateway response path for the listed tools."""

    def __init__(self, tools: Iterable[str], guard: Any = None):
        from interceptor.kubernetes_secrets import KubernetesDiagnosticGuard
        self.tools = frozenset(tools)
        self.guard = guard or KubernetesDiagnosticGuard(allow_raw_secrets=False)

    def _handled(self, tool_calls: List[Dict[str, Any]]) -> List[tuple]:
        handled = []
        for el in tool_calls:
            params = el.get("params") if isinstance(el, dict) else None
            name = params.get("name") if isinstance(params, Mapping) else None
            if isinstance(name, str) and name in self.tools:
                handled.append((name, params.get("arguments", {})))
        return handled

    def check_request(self, tool_calls: List[Dict[str, Any]]) -> None:
        from interceptor.kubernetes_secrets import KubernetesSecretSecurityError
        for name, arguments in self._handled(tool_calls):
            try:
                self.guard.intercept_tool_request(name, arguments if isinstance(arguments, Mapping) else {})
            except KubernetesSecretSecurityError:
                raise ProtectionDenied("kubernetes_raw_secret_request") from None

    def redact(self, tool_calls: List[Dict[str, Any]], rpc_resp: Any) -> Any:
        handled = self._handled(tool_calls)
        if not handled:
            return rpc_resp
        # Every reply in an exchange that called a listed tool is scrubbed;
        # over-redacting a neighbour in a batch is the safe direction.
        tool = handled[0][0]
        replies = rpc_resp if isinstance(rpc_resp, list) else [rpc_resp]
        cleaned = []
        for reply in replies:
            if isinstance(reply, dict):
                reply = dict(reply)
                for field in ("result", "error"):
                    if field in reply:
                        reply[field] = self.guard.intercept_tool_response(tool, reply[field])
            cleaned.append(reply)
        return cleaned if isinstance(rpc_resp, list) else cleaned[0]


class Protections:
    """Gateway hooks for the enabled packs (see the two call sites in proxy.py)."""

    def __init__(self, document: Mapping[str, Any], *, workflow: Any = None, kubernetes: Optional[KubernetesRedaction] = None):
        self.document = dict(document)
        self.workflow = workflow
        self.kubernetes = kubernetes

    def tools(self) -> set:
        return {tool for section in self.document.values() for tool in section["tools"]}

    def before_dispatch(self, principal: Any, tool_calls: List[Dict[str, Any]], headers: Any, *,
                        single: bool, runtime_security: Any = None,
                        audit_sink: Optional[Callable[[Dict[str, Any]], None]] = None) -> None:
        if self.kubernetes is not None:
            self.kubernetes.check_request(tool_calls)
        # RuntimeSecurity enforces the same gate itself (with policy-derived
        # coordinates) when it was constructed with it; never consume twice.
        if self.workflow is not None and getattr(runtime_security, "workflow_approval_guard", None) is not self.workflow:
            from interceptor.workflow_approval import WorkflowApprovalError
            try:
                self.workflow.enforce_calls(principal, tool_calls, headers, single=single, audit_sink=audit_sink)
            except WorkflowApprovalError:
                raise ProtectionDenied("workflow_approval_required") from None

    def after_dispatch(self, tool_calls: List[Dict[str, Any]], rpc_resp: Any) -> Any:
        if self.kubernetes is None:
            return rpc_resp
        return self.kubernetes.redact(tool_calls, rpc_resp)


def load_protections(config_path: str | Path) -> Dict[str, Dict[str, List[str]]]:
    import yaml
    try:
        raw = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        return {}
    if not isinstance(raw, Mapping):
        raise ProtectionPackError("configuration root must be a mapping")
    return parse_protections(raw.get("protections"))


def configured_protections(config_path: str | Path, state_path: str | Path, action_policy: Any) -> Optional[Protections]:
    """Production construction; raises RuntimeError (refuse to start) when unsafe."""
    try:
        document = load_protections(config_path)
    except (ProtectionPackError, ValueError) as exc:
        raise RuntimeError(f"Malformed protection pack: {exc}") from None
    except Exception:
        raise RuntimeError("Protection pack configuration unreadable") from None
    bindings = getattr(action_policy, "bindings", {}) or {}
    bound = any(isinstance(b, Mapping) and b.get("require_workflow_approval") is True for b in bindings.values())
    workflow = kubernetes = None
    if "workflow_approval" in document or bound:
        from interceptor.workflow_approval import WorkflowApprovalGate, WorkflowApprovalStore
        workflow = WorkflowApprovalGate(WorkflowApprovalStore(state_path),
                                        tools=document.get("workflow_approval", {}).get("tools", ()),
                                        action_policy=action_policy)
    if "kubernetes_redaction" in document:
        kubernetes = KubernetesRedaction(document["kubernetes_redaction"]["tools"])
    if workflow is None and kubernetes is None:
        return None
    return Protections(document, workflow=workflow, kubernetes=kubernetes)


def require_pinned(protections: Optional[Protections], pinned: Iterable[str]) -> None:
    """Every pack tool must be an approved, schema-pinned tool (fail closed)."""
    if protections is None:
        return
    missing = sorted(protections.tools() - set(pinned))
    if missing:
        raise RuntimeError("Protection pack names a tool without an approved schema pin: " + ", ".join(missing))
