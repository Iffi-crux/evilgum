"""EG-16: every audited request ends with exactly one terminal outcome record.

The terminal record carries ``final`` (allow, deny, refused or error), a typed
reason when the gateway wrote it itself, and the same ``correlation_id`` as the
request's intent and intermediate records. Runtime refusals after the forward
intent (project trust, signed mode policy, runtime authorization) used to
return without any terminal record; an audit-store failure at the terminal
write must withhold the response instead of leaving the outcome unrecorded.
Synthetic data only.
"""
import json
from collections import defaultdict

import httpx
import pytest

from interceptor import audit_schema
from interceptor.audit import AuditLog
from tests.conftest import make_token

TOOL = "calculate_math"
MCP = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}


def events(path):
    return [json.loads(line)["event"] for line in open(path, encoding="utf-8") if line.strip()]


def by_request(path):
    grouped = defaultdict(list)
    for event in events(path):
        grouped[event.get("correlation_id")].append(event)
    return grouped


def finals(group):
    return [e for e in group if e.get("final") is not None]


def call(request_id, tool=TOOL):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": tool, "arguments": {"a": 1}}}


def ok_upstream(effects):
    def handler(request):
        message = json.loads(request.content)
        effects.append(message)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message.get("id"), "result": {"content": []}})
    return httpx.MockTransport(handler)


def failing_upstream():
    def handler(request):
        raise httpx.ConnectError("synthetic upstream failure")
    return httpx.MockTransport(handler)


class FlakyCheck:
    """Passes the first check (request start), fails the re-check before dispatch."""

    def __init__(self):
        self.calls = 0

    def check(self, *args):
        self.calls += 1
        if self.calls % 2 == 0:
            raise RuntimeError("changed")


async def post_all(app, priv, bodies, headers=None):
    agent = {"Authorization": "Bearer " + make_token(priv), **MCP, **(headers or {})}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        return [await client.post("/mcp", headers=agent, json=body) for body in bodies]


@pytest.mark.asyncio
async def test_allow_deny_and_upstream_error_each_end_with_one_correlated_terminal(build, tmp_path):
    path = tmp_path / "audit.log.jsonl"
    audit = AuditLog(str(path))
    effects = []
    async with httpx.AsyncClient(transport=ok_upstream(effects)) as upstream:
        app, _deps, _, priv = build(roles={"agent-1": [TOOL]}, upstream=upstream, audit=audit,
                                    cfg_overrides={"audit_required": True})
        allowed, denied = await post_all(app, priv, [call(1), call(2, tool="not_granted")])
    async with httpx.AsyncClient(transport=failing_upstream()) as upstream:
        app, _deps, _, priv = build(roles={"agent-1": [TOOL]}, upstream=upstream, audit=audit,
                                    cfg_overrides={"audit_required": True})
        (failed,) = await post_all(app, priv, [call(3)])
    audit.close()
    assert "error" not in allowed.json() and "error" in denied.json() and failed.status_code == 502
    groups = by_request(path)
    assert None not in groups, "every request record carries a correlation id"
    assert len(groups) == 3
    seen = []
    for group in groups.values():
        terminal = finals(group)
        assert len(terminal) == 1, [e["outcome"] for e in group]
        assert terminal[0] is group[-1]
        if any(e["outcome"] == "forward_intent" for e in group):
            assert group.index(terminal[0]) > [e["outcome"] for e in group].index("forward_intent")
        seen.append(terminal[0]["final"])
    assert sorted(seen) == ["allow", "deny", "error"]
    error = next(finals(g)[0] for g in groups.values() if finals(g)[0]["final"] == "error")
    assert error["reason_code"] in audit_schema.TERMINAL_REASON_CODES
    assert AuditLog.verify_chain(str(path))["ok"]


@pytest.mark.asyncio
@pytest.mark.parametrize("dependency,reason", [("project_trust", "project_trust_changed"),
                                               ("mode_policy", "mode_policy_changed")])
async def test_runtime_refusal_after_intent_records_a_terminal_refusal(build, tmp_path, dependency, reason):
    path = tmp_path / "audit.log.jsonl"
    audit = AuditLog(str(path))
    effects = []
    async with httpx.AsyncClient(transport=ok_upstream(effects)) as upstream:
        app, deps, _, priv = build(roles={"agent-1": [TOOL]}, upstream=upstream, audit=audit,
                                   cfg_overrides={"audit_required": True})
        setattr(deps, dependency, FlakyCheck())
        (response,) = await post_all(app, priv, [call(1)])
    audit.close()
    assert response.status_code == 503 and effects == []
    (group,) = by_request(path).values()
    outcomes = [e["outcome"] for e in group]
    assert "forward_intent" in outcomes
    terminal = finals(group)
    assert len(terminal) == 1 and terminal[0] is group[-1]
    assert terminal[0]["final"] == "refused" and terminal[0]["reason_code"] == reason
    assert terminal[0]["outcome"] == audit_schema.TERMINAL_RECORD


@pytest.mark.asyncio
async def test_parse_errors_and_unknown_methods_are_terminal_refusals(build, tmp_path):
    path = tmp_path / "audit.log.jsonl"
    audit = AuditLog(str(path))
    app, _deps, _, priv = build(roles={"agent-1": [TOOL]}, audit=audit, cfg_overrides={"audit_required": True})
    responses = await post_all(app, priv, [{"jsonrpc": "2.0", "id": 9, "method": "sampling/createMessage"}])
    audit.close()
    assert responses[0].status_code == 400
    (group,) = by_request(path).values()
    (terminal,) = finals(group)
    assert terminal["final"] == "refused" and terminal["reason_code"] == "invalid_request"


class TerminalFailingAudit(AuditLog):
    """The audit store fails exactly when the outcome would be recorded."""

    def append(self, event, **kwargs):
        if event.get("final") is not None or event.get("outcome") in {"allow", audit_schema.TERMINAL_RECORD}:
            raise OSError("synthetic audit store failure")
        return super().append(event, **kwargs)

    async def append_async(self, event, **kwargs):
        if event.get("final") is not None or event.get("outcome") in {"allow", audit_schema.TERMINAL_RECORD}:
            raise OSError("synthetic audit store failure")
        return await super().append_async(event, **kwargs)


@pytest.mark.asyncio
async def test_unrecordable_outcome_withholds_the_response(build, tmp_path):
    path = tmp_path / "audit.log.jsonl"
    audit = TerminalFailingAudit(str(path))
    effects = []
    async with httpx.AsyncClient(transport=ok_upstream(effects)) as upstream:
        app, _deps, _, priv = build(roles={"agent-1": [TOOL]}, upstream=upstream, audit=audit,
                                    cfg_overrides={"audit_required": True})
        (response,) = await post_all(app, priv, [call(1)])
    audit.close()
    assert len(effects) == 1
    assert response.status_code == 503
    assert "outcome not recorded" in response.text and "result" not in response.json()


def test_record_final_counts_terminal_records_only():
    assert audit_schema.record_final({"outcome": "forward_intent", "correlation_id": "c"}) is None
    assert audit_schema.record_final({"outcome": "allow_action", "correlation_id": "c"}) is None
    assert audit_schema.record_final({"outcome": "would_deny_waf", "correlation_id": "c"}) is None
    assert audit_schema.record_final({"outcome": "deny_waf", "correlation_id": "c", "final": "deny"}) == "deny"
    # A second terminal-looking record of the same request is not counted twice.
    assert audit_schema.record_final({"outcome": "deny_rbac", "correlation_id": "c"}) is None
    # Records written before EG-16 keep their legacy meaning.
    assert audit_schema.record_final({"outcome": "allow"}) == "allow"
    assert audit_schema.record_final({"outcome": "forward_intent"}) is None
    assert audit_schema.terminal_reason("free text with a value") == "unspecified"
