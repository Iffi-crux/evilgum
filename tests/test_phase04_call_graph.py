import base64
import json
import time
from dataclasses import asdict
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from interceptor.call_graph import CallGraph
from interceptor.provider_receipts import ProviderReceiptVerifier, DOMAIN as RECEIPT_DOMAIN, canonical_receipt
from tests.conftest import make_token
from tests.test_runtime_security import credentials, runtime


class Audit:
    def __init__(self): self.events = []
    def append(self, event): self.events.append(event)


def sign_receipt(key, payload):
    envelope = {"key_id": "provider-key", "payload": payload,
                "signature": base64.urlsafe_b64encode(key.sign(RECEIPT_DOMAIN + canonical_receipt(payload))).decode()}
    return base64.urlsafe_b64encode(canonical_receipt(envelope)).decode()


def prepare(runtime, tmp_path, arguments):
    key = Ed25519PrivateKey.generate()
    runtime.call_graph = CallGraph(tmp_path / "graph.db", key, "lineage-key")
    provider_key = Ed25519PrivateKey.generate()
    runtime.receipt_verifier = ProviderReceiptVerifier({("local-provider", "provider-key"): provider_key.public_key()})
    principal = SimpleNamespace(tenant_id="default", agent_id="agent-1", session_id="sess-1")
    element = {"params": {"name": "calculate_math", "arguments": arguments}}
    headers = credentials(runtime, arguments)
    intent_id, marker = runtime.before_dispatch(principal, element, headers, Audit())
    intent = runtime.attestor.verify(marker)
    now = int(time.time())
    payload = {**asdict(intent), "version": 1, "event_id": "provider-event-1",
               "state": "COMPLETED", "issued_at": now, "expires_at": now + 60}
    return key, provider_key, intent_id, sign_receipt(provider_key, payload), headers


def test_complete_signed_lineage_and_no_credentials(runtime, tmp_path):
    args = {"workspace": "test", "a": 2, "b": 3}
    key, _, intent_id, receipt, headers = prepare(runtime, tmp_path, args)
    assert runtime.after_dispatch(intent_id, receipt=receipt)
    envelope = runtime.call_graph.export("default", intent_id)
    payload = CallGraph.verify(envelope, key.public_key())
    assert payload["verification"]["complete"] is True
    assert [e["kind"] for e in payload["events"]] == [
        "identity", "policy", "delegation", "approval", "intent", "provider_receipt", "outcome"]
    encoded = json.dumps(payload)
    assert headers["x-evilgum-approval"] not in encoded
    assert headers["x-evilgum-delegation"] not in encoded


def test_missing_provider_receipt_is_explicitly_incomplete(runtime, tmp_path):
    key, _, intent_id, _, _ = prepare(runtime, tmp_path, {"workspace": "test"})
    runtime.after_dispatch(intent_id)
    payload = CallGraph.verify(runtime.call_graph.export("default", intent_id), key.public_key())
    assert payload["verification"]["complete"] is False
    assert payload["verification"]["missing"] == ["provider_receipt"]
    assert payload["verification"]["final_state"] == "ACCEPTED"


def test_tamper_and_cross_tenant_export_are_rejected(runtime, tmp_path):
    key, _, intent_id, receipt, _ = prepare(runtime, tmp_path, {"workspace": "test"})
    runtime.after_dispatch(intent_id, receipt=receipt)
    with pytest.raises(ValueError, match="not found"):
        runtime.call_graph.export("another-tenant", intent_id)
    with runtime.call_graph._db() as db:
        db.execute("UPDATE call_graph_events SET payload=? WHERE kind='policy'", ('{"allowed":false}',))
    with pytest.raises(ValueError, match="tampered"):
        runtime.call_graph.export("default", intent_id)


def test_receipt_replay_does_not_extend_graph(runtime, tmp_path):
    key, _, intent_id, receipt, _ = prepare(runtime, tmp_path, {"workspace": "test"})
    assert runtime.reconcile_receipt(intent_id, receipt) == "COMPLETED"
    count = len(CallGraph.verify(runtime.call_graph.export("default", intent_id), key.public_key())["events"])
    assert runtime.reconcile_receipt(intent_id, receipt) == "DUPLICATE"
    assert len(CallGraph.verify(runtime.call_graph.export("default", intent_id), key.public_key())["events"]) == count


def test_duplicate_receipt_repairs_interrupted_graph_write(runtime, tmp_path):
    key, _, intent_id, receipt, _ = prepare(runtime, tmp_path, {"workspace": "test"})
    assert runtime.reconcile_receipt(intent_id, receipt) == "COMPLETED"
    with runtime.call_graph._db() as db:
        db.execute("DELETE FROM call_graph_events WHERE kind='outcome'")
    assert runtime.reconcile_receipt(intent_id, receipt) == "DUPLICATE"
    payload = CallGraph.verify(runtime.call_graph.export("default", intent_id), key.public_key())
    assert payload["verification"]["complete"] is True


def test_structurally_wrong_edges_cannot_be_exported_as_complete(tmp_path):
    graph = CallGraph(tmp_path / "wrong.db", Ed25519PrivateKey.generate(), "key")
    identity = graph.append("intent", "tenant", "identity", {"agent": "agent"})
    policy = graph.append("intent", "tenant", "policy", {"allowed": True}, [identity])
    intent = graph.append("intent", "tenant", "intent", {
        "approval_required": False, "delegation_required": False}, [identity])
    receipt = graph.append("intent", "tenant", "provider_receipt", {"state": "COMPLETED"}, [intent])
    graph.append("intent", "tenant", "outcome", {"state": "COMPLETED"}, [receipt])
    with pytest.raises(ValueError, match="intent authorization edges"):
        graph.export("tenant", "intent")


def test_graph_storage_failure_prevents_dispatch_authorization(runtime, tmp_path):
    runtime.call_graph = CallGraph(tmp_path / "graph.db", Ed25519PrivateKey.generate(), "key")
    runtime.call_graph.path = str(tmp_path / "missing" / "graph.db")
    principal = SimpleNamespace(tenant_id="default", agent_id="agent-1", session_id="sess-1")
    args = {"workspace": "test"}
    with pytest.raises(Exception):
        runtime.before_dispatch(principal, {"params": {"name": "calculate_math", "arguments": args}},
                                credentials(runtime, args), Audit())


@pytest.mark.asyncio
async def test_operator_export_is_tenant_scoped_and_signed(build, runtime, tmp_path):
    args = {"workspace": "test"}
    key, _, intent_id, receipt, _ = prepare(runtime, tmp_path, args)
    runtime.after_dispatch(intent_id, receipt=receipt)
    audit = Audit()
    app, deps, _, private = build(audit=audit)
    deps.runtime_security, deps.action_policy = runtime, runtime.policy
    headers = {"Authorization": "Bearer " + make_token(private, scopes="mcp.admin")}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/admin/security/lineage/export", headers=headers, json={"intent_id": intent_id})
        missing = await client.post("/admin/security/lineage/export",
                                    headers={"Authorization": "Bearer " + make_token(private, scopes="mcp.admin", tenant="other")},
                                    json={"intent_id": intent_id})
    assert response.status_code == 200
    assert CallGraph.verify(response.json(), key.public_key())["verification"]["complete"] is True
    assert missing.status_code == 404
