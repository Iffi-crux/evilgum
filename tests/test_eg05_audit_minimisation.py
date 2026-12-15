"""EG-05: argument values bound by policy never reach audit data.

Unique synthetic markers are sent as tool-argument values that the action policy
binds as resource coordinates (and as the action itself), as resource URIs and as
prompt names, for allowed and denied calls. The stored audit log, the client-facing
error responses, the inventory store and the call-intent audit record must not
contain any marker; the audit chain must still verify. Correlation stays possible
through opaque, keyed, tenant-scoped references.
"""
import glob
import json
import sqlite3
import uuid

import httpx
import pytest

from interceptor.action_policy import ActionDecision, ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.audit import AuditLog
from interceptor.delegation import DelegationAuthority
from interceptor.inventory import InventoryStore
from interceptor.outcomes import OutcomeLedger
from interceptor.runtime_security import RuntimeSecurity
from tests.conftest import make_token
from tests.test_resources_prompts import FILES, README, SUMMARY, Upstream, approve, observe, Session
from interceptor.mcp_transport import LEGACY_VERSION

MARK = "EG05m" + uuid.uuid4().hex[:12]
TOOL = "calculate_math"
MCP = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}


def marker(kind):
    return f"{MARK}-{kind}"


def policy_document():
    return {"enabled": True, "version": "eg05-v1",
            "bindings": {TOOL: {"action_path": "op", "resources": {"account": "account", "path": "target.path"}}},
            "rules": [
                {"effect": "deny", "tenant": "default", "agent": "agent-1", "tool": TOOL,
                 "actions": ["read"], "resources": [{"account": "*", "path": "blocked/*"}]},
                {"effect": "allow", "tenant": "default", "agent": "agent-1", "tool": TOOL,
                 "actions": ["read"], "resources": [{"account": "*", "path": "*"}]}]}


def audit_text(path):
    return "".join(open(name, encoding="utf-8").read() for name in sorted(glob.glob(str(path) + "*"))
                   if not name.endswith(".key"))


def records(path):
    return [json.loads(line)["event"] for line in open(path, encoding="utf-8") if line.strip()]


@pytest.fixture(autouse=True)
def no_operator_key(monkeypatch):
    monkeypatch.delenv("AUDIT_REFERENCE_KEY_FILE", raising=False)


def upstream_transport(effects):
    def handler(request):
        message = json.loads(request.content)
        effects.append(message)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message.get("id"), "result": {"content": []}})
    return httpx.MockTransport(handler)


def call(request_id, **arguments):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": TOOL, "arguments": arguments}}


@pytest.mark.asyncio
async def test_bound_argument_markers_never_reach_audit_errors_or_inventory(build, tmp_path):
    audit_path = tmp_path / "audit.log.jsonl"
    audit = AuditLog(str(audit_path))
    inventory = InventoryStore(tmp_path / "state.db")
    effects = []
    async with httpx.AsyncClient(transport=upstream_transport(effects)) as upstream:
        app, deps, _, priv = build(roles={"agent-1": [TOOL]}, upstream=upstream, audit=audit, inventory=inventory,
                                   cfg_overrides={"audit_required": True})
        deps.action_policy = ActionPolicyEngine(policy_document())
        agent = {"Authorization": "Bearer " + make_token(priv), **MCP}
        sent = [
            call(1, op="read", account=marker("allow-account"), target={"path": marker("allow-path")},
                 body=marker("allow-body")),
            call(2, op="read", account=marker("deny-account"), target={"path": "blocked/" + marker("deny-path")}),
            call(3, op=marker("deny-action"), account=marker("nogrant-account"), target={"path": "x"}),
            call(4, op="read", account=marker("allow-account"), target={"path": marker("allow-path-2")}),
        ]
        responses = []
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            for body in sent:
                responses.append(await client.post("/mcp", headers=agent, json=body))
    audit.close()
    allowed, explicit_deny, no_grant, allowed_again = (r.json() for r in responses)
    assert "error" not in allowed and "error" not in allowed_again
    assert "error" in explicit_deny and "error" in no_grant
    assert len(effects) == 2  # enforcement still saw the values: only the two allowed calls left

    # Client-facing errors carry no argument value.
    for response in responses:
        assert MARK not in response.text

    # Stored audit: no marker anywhere, chain still verifies.
    assert MARK not in audit_text(audit_path)
    assert AuditLog.verify_chain(str(audit_path))["ok"]

    from interceptor.audit_schema import DECISION_DETAIL_FIELDS
    decisions = [e for e in records(audit_path) if e["outcome"] in {"allow_action", "deny_action"}]
    assert [e["outcome"] for e in decisions] == ["allow_action", "deny_action", "deny_action", "allow_action"]
    details = [json.loads(e["detail"]) for e in decisions]
    for detail in details:
        assert set(detail) <= DECISION_DETAIL_FIELDS
        assert detail["resource_fields"] == ["account", "path"]
        assert all(ref.startswith("ref:") for ref in detail["resource_refs"].values())
    assert details[0]["action"] == "read" and details[0]["reason_code"] == "allow_rule"
    assert details[1]["reason_code"] == "explicit_deny"
    # An action taken from the arguments that the policy never names is a value, not vocabulary.
    assert "action" not in details[2] and details[2]["action_ref"].startswith("ref:")
    assert details[2]["reason_code"] == "no_grant"
    # Same value, same tenant: same opaque reference (correlation without the value).
    assert details[0]["resource_refs"]["account"] == details[3]["resource_refs"]["account"]
    assert details[0]["resource_refs"]["path"] != details[3]["resource_refs"]["path"]

    # Inventory (portal activity view source): no marker in any table.
    with sqlite3.connect(tmp_path / "state.db") as db:
        dump = "\n".join(db.iterdump())
    assert MARK not in dump
    actions = [row["action"] for row in inventory.query("default", "events")["items"]]
    assert "read" in actions and all(a is None or a == "read" or a.startswith("ref:") for a in actions)


@pytest.mark.asyncio
async def test_authorized_intent_record_carries_no_bound_values(build, tmp_path):
    document = {"enabled": True, "version": "eg05-intent",
                "bindings": {TOOL: {"static_action": "call", "resources": {"workspace": "workspace"}}},
                "rules": [{"effect": "allow", "tenant": "default", "agent": "*", "tool": TOOL,
                           "actions": ["call"], "resources": [{"workspace": "*"}]}]}
    policy = ActionPolicyEngine(document)
    db = tmp_path / "security.db"
    runtime = RuntimeSecurity(policy, ApprovalStore(db), DelegationAuthority(b"x" * 32, path=db), OutcomeLedger(db))
    audit_path = tmp_path / "audit.log.jsonl"
    audit = AuditLog(str(audit_path))
    effects = []
    async with httpx.AsyncClient(transport=upstream_transport(effects)) as upstream:
        app, deps, _, priv = build(roles={"agent-1": [TOOL]}, upstream=upstream, audit=audit)
        deps.action_policy = policy
        deps.runtime_security = runtime
        agent = {"Authorization": "Bearer " + make_token(priv), **MCP}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/mcp", headers=agent, json=call(1, workspace=marker("intent")))
    audit.close()
    assert "error" not in response.json() and len(effects) == 1 and MARK not in response.text
    assert MARK not in audit_text(audit_path)
    intent = next(e for e in records(audit_path) if e["outcome"] == "authorized_intent")
    detail = json.loads(intent["detail"])
    assert detail["action"] == "call" and detail["resource_fields"] == ["workspace"]
    assert AuditLog.verify_chain(str(audit_path))["ok"]


@pytest.mark.asyncio
async def test_resource_uri_and_prompt_name_markers_never_reach_audit(build, tmp_path):
    audit_path = tmp_path / "audit.log.jsonl"
    audit = AuditLog(str(audit_path))
    upstream = Upstream()
    async with httpx.AsyncClient(transport=upstream.transport()) as up:
        # EG-10: resource, template and prompt access is an explicit grant.
        app, deps, _, priv = build(roles={"agent-1": ["http_post", "resource:*", "resource-template:*", "prompt:*"]},
                                   upstream=up, audit=audit)
        approve(deps, prompts=[SUMMARY], resources=[README], templates=[FILES])
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            session = Session(client, priv, LEGACY_VERSION)
            await observe(session)
            responses = [
                await session.rpc("resources/read", uri=README["uri"]),
                await session.rpc("resources/read", uri="repo://files/" + marker("template")),
                await session.rpc("resources/read", uri="repo://secret/" + marker("denied-uri")),
                await session.rpc("prompts/get", name=marker("denied-prompt")),
                await session.rpc("prompts/get", name="summarize", arguments={"topic": marker("topic")}),
            ]
    audit.close()
    assert "result" in responses[1].json() and "error" in responses[2].json() and "error" in responses[3].json()
    for response in responses[2:4]:   # error responses (an allowed reply is the server's own content)
        assert MARK not in response.text
    assert MARK not in audit_text(audit_path)
    assert AuditLog.verify_chain(str(audit_path))["ok"]
    reads = [(e["outcome"], e["detail"]) for e in records(audit_path)
             if e["outcome"] in {"allow_resource", "deny_resource", "allow_prompt", "deny_prompt"}]
    # An approved exact pin is operator configuration and stays readable; everything a caller chose is a reference.
    assert reads[0] == ("allow_resource", README["uri"])
    assert reads[1][0] == "allow_resource" and reads[1][1].startswith("ref:") and reads[1][1].endswith("(template)")
    assert reads[2][0] == "deny_resource" and reads[2][1].startswith("ref:")
    assert reads[3][0] == "deny_prompt" and reads[3][1].startswith("ref:")
    assert reads[4] == ("allow_prompt", "summarize")


def test_references_are_keyed_tenant_scoped_and_stable_across_restarts(tmp_path):
    from interceptor.audit_schema import AuditReferences
    key = tmp_path / "audit-reference.key"
    first = AuditReferences.from_file(str(key))
    again = AuditReferences.from_file(str(key))
    other = AuditReferences.from_file(str(tmp_path / "other.key"))
    value = marker("ref")
    assert first.ref("tenant-a", value) == again.ref("tenant-a", value)        # durable key: stable refs
    assert first.ref("tenant-a", value) != first.ref("tenant-b", value)        # tenant-scoped
    assert first.ref("tenant-a", value) != other.ref("tenant-a", value)        # keyed (per workspace key)
    assert MARK not in first.ref("tenant-a", value)
    assert (key.stat().st_mode & 0o077) == 0 or __import__("os").name == "nt"


def test_operator_key_file_is_used_when_configured(tmp_path, monkeypatch):
    from interceptor.audit_schema import AuditReferences, references_for
    key = tmp_path / "operator.key"
    key.write_bytes(b"k" * 32)
    monkeypatch.setenv("AUDIT_REFERENCE_KEY_FILE", str(key))

    class FileAudit:
        path = str(tmp_path / "data" / "audit.log.jsonl")
    refs = references_for(FileAudit())
    assert refs is not None and refs.durable
    assert refs.ref("t", "v") == AuditReferences(b"k" * 32).ref("t", "v")
    assert not (tmp_path / "data" / "audit-reference.key").exists()


def test_detail_without_a_reference_key_keeps_field_names_only():
    from interceptor.audit_schema import DECISION_DETAIL_FIELDS, decision_detail
    decision = ActionDecision(False, "no exact action/resource grant matched", marker("action"),
                              (("account", marker("account")),), "v1")
    for text in (decision.audit_detail(), decision_detail(None, TOOL, decision, "default", None)):
        detail = json.loads(text)
        assert MARK not in text and detail["resource_fields"] == ["account"]
        assert "resource_refs" not in detail and "action" not in detail
        assert set(detail) <= DECISION_DETAIL_FIELDS


def test_unlisted_reason_text_is_reduced_to_a_code():
    decision = ActionDecision(False, "unexpected " + marker("reason"), "", (), "v1")
    detail = json.loads(decision.audit_detail())
    assert detail["reason_code"] == "unspecified" and "reason" not in detail
    policy_path = ActionDecision(False, "missing policy field 'target.path'", "", (), "v1")
    assert json.loads(policy_path.audit_detail())["reason"] == "missing policy field 'target.path'"
