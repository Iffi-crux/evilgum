"""Phase 7: authenticated, attenuated and revocable delegated identities."""
import json
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.call_graph import CallGraph
from interceptor.delegation import DelegationAuthority, MAX_DEPTH
from interceptor.identity_registry import IdentityRegistry
from interceptor.outcomes import OutcomeLedger
from interceptor.runtime_security import RuntimeSecurity
from tests.conftest import make_token
from tests.test_phase05_compatibility import modern_request


SECRET = b"phase-seven-delegation-test-secret"


class Audit:
    def __init__(self, fail=False):
        self.events = []
        self.fail = fail

    def append(self, event):
        if self.fail:
            raise OSError("synthetic audit failure")
        self.events.append(event)


def authority(tmp_path=None, now=100):
    path = tmp_path / "delegation.db" if tmp_path is not None else None
    return DelegationAuthority(SECRET, clock=lambda: now, path=path)


def principal(subject="orchestrator", session="orchestrator-session", tenant="acme"):
    return SimpleNamespace(agent_id=subject, session_id=session, tenant_id=tenant)


def test_two_hop_chain_allows_different_actor_sessions_and_only_attenuates():
    service = authority()
    root = service.issue_root(
        tenant="acme", subject="orchestrator", session_id="orchestrator-session",
        capabilities=["issues.read", "issues.write"], ttl_seconds=600,
    )
    worker = service.exchange_for_principal(
        root, principal(), subject="worker", session_id="worker-session",
        capabilities=["issues.read"], ttl_seconds=300,
    )
    reviewer = service.exchange_for_principal(
        worker, principal("worker", "worker-session"),
        subject="reviewer", session_id="reviewer-session",
        capabilities=["issues.read"], ttl_seconds=60,
    )
    chain = service.verify_chain(reviewer)
    assert [hop["sub"] for hop in chain] == ["orchestrator", "worker", "reviewer"]
    assert [hop["session_id"] for hop in chain] == [
        "orchestrator-session", "worker-session", "reviewer-session"]
    assert [hop["depth"] for hop in chain] == [0, 1, 2]
    assert chain[-1]["capabilities"] == ["issues.read"]
    with pytest.raises(ValueError, match="expansion"):
        service.exchange_for_principal(
            worker, principal("worker", "worker-session"),
            subject="attacker", session_id="attacker-session",
            capabilities=["issues.write"],
        )


@pytest.mark.parametrize("revoked_subject", ["orchestrator", "worker", "reviewer"])
def test_revoking_any_actor_invalidates_the_complete_descendant_chain(revoked_subject):
    service = authority()
    root = service.issue_root(
        tenant="acme", subject="orchestrator", session_id="orchestrator-session",
        capabilities=["read"],
    )
    child = service.delegate(
        root, subject="worker", session_id="worker-session", capabilities=["read"])
    leaf = service.delegate(
        child, subject="reviewer", session_id="reviewer-session", capabilities=["read"])
    service.revoke_subject("acme", revoked_subject)
    with pytest.raises(ValueError, match="subject revoked"):
        service.verify(leaf)


def test_exchange_is_bound_to_current_tenant_actor_and_session():
    service = authority()
    root = service.issue_root(
        tenant="acme", subject="orchestrator", session_id="orchestrator-session",
        capabilities=["read"],
    )
    for caller in (
        principal(subject="other"),
        principal(session="other-session"),
        principal(tenant="other"),
    ):
        with pytest.raises(ValueError, match="authenticated actor"):
            service.exchange_for_principal(
                root, caller, subject="worker", session_id="worker-session",
                capabilities=["read"],
            )


def test_depth_bound_expiry_and_durable_ancestor_revocation(tmp_path):
    service = authority(tmp_path)
    token = service.issue_root(
        tenant="acme", subject="agent-0", session_id="session-0",
        capabilities=["read"], ttl_seconds=50,
    )
    root_id = service.verify(token)["id"]
    for depth in range(1, MAX_DEPTH + 1):
        token = service.delegate(
            token, subject=f"agent-{depth}", session_id=f"session-{depth}",
            capabilities=["read"], ttl_seconds=3600,
        )
    assert service.verify(token)["exp"] == 150
    with pytest.raises(ValueError, match="too deep"):
        service.delegate(
            token, subject="agent-9", session_id="session-9", capabilities=["read"])
    service.revoke(root_id)
    restored = authority(tmp_path)
    with pytest.raises(ValueError, match="revoked"):
        restored.verify(token)


def phase_runtime(tmp_path):
    policy = ActionPolicyEngine({
        "enabled": True,
        "version": "phase-7",
        "bindings": {
            "calculate_math": {
                "static_action": "calculate",
                "resources": {"workspace": "workspace"},
                "require_approval": False,
                "require_delegation": True,
            }
        },
        "rules": [{
            "effect": "allow",
            "tenant": "acme",
            "agent": "worker",
            "tool": "calculate_math",
            "actions": ["calculate"],
            "resources": [{"workspace": "test"}],
        }],
    })
    path = tmp_path / "runtime.db"
    service = RuntimeSecurity(
        policy,
        ApprovalStore(path),
        DelegationAuthority(SECRET, path=path),
        OutcomeLedger(path),
    )
    key = Ed25519PrivateKey.generate()
    service.call_graph = CallGraph(path, key, "phase-7-lineage")
    return service, key


def mcp_headers(token, delegation):
    return {
        "Authorization": "Bearer " + token,
        "X-EvilGum-Delegation": delegation,
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
    }


@pytest.mark.asyncio
async def test_real_gateway_exchange_dispatch_lineage_and_ancestor_offboarding(
        build, tmp_path):
    runtime, graph_key = phase_runtime(tmp_path)
    audit = Audit()
    captured = []

    async def provider(request):
        captured.append(request)
        sent = json.loads(request.content)
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": sent["id"],
            "result": {"content": [{"type": "text", "text": "5"}], "isError": False},
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        registry = IdentityRegistry(tmp_path / "identities.db")
        app, deps, _, private_key = build(
            roles={("acme", "worker"): ["calculate_math"]},
            upstream=upstream,
            audit=audit,
            identity_registry=registry,
            cfg_overrides={"require_tenant_claim": True},
        )
        deps.runtime_security = runtime
        deps.action_policy = runtime.policy
        root = runtime.delegations.issue_root(
            tenant="acme", subject="orchestrator", session_id="orchestrator-session",
            capabilities=["calculate", "review"],
        )
        orchestrator_headers = {
            "Authorization": "Bearer " + make_token(
                private_key, sub="orchestrator", sid="orchestrator-session",
                tenant="acme", scopes="mcp.delegate"),
            "X-EvilGum-Delegation": root,
        }
        async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="https://gateway.test") as client:
            exchange = await client.post(
                "/security/delegations/exchange",
                headers=orchestrator_headers,
                json={
                    "subject": "worker",
                    "session_id": "worker-session",
                    "capabilities": ["calculate"],
                    "ttl_seconds": 180,
                },
            )
            assert exchange.status_code == 200
            assert exchange.headers["cache-control"] == "no-store"
            child = exchange.json()["token"]
            worker_token = make_token(
                private_key, sub="worker", sid="worker-session", tenant="acme")
            call = modern_request(
                "tools/call", request_id=7, name="calculate_math",
                arguments={"workspace": "test", "a": 2, "b": 3})
            allowed = await client.post(
                "/mcp", json=call, headers=mcp_headers(worker_token, child))
            assert allowed.status_code == 200 and "result" in allowed.json()
            assert len(captured) == 1
            assert "authorization" not in captured[0].headers
            assert "x-evilgum-delegation" not in captured[0].headers

            intent_id = next(
                event["intent_id"] for event in audit.events
                if event.get("outcome") == "authorized_intent")
            events = runtime.call_graph._events("acme", intent_id)
            delegation = next(event for event in events if event["kind"] == "delegation")
            assert [hop["subject"] for hop in delegation["payload"]["actor_chain"]] == [
                "orchestrator", "worker"]
            encoded = json.dumps(events)
            assert root not in encoded and child not in encoded

            admin = {
                "Authorization": "Bearer " + make_token(
                    private_key, sub="security-admin", sid="admin-session",
                    tenant="acme", scopes="mcp.admin")}
            offboard = await client.post(
                "/admin/security/identities/orchestrator/offboard",
                headers=admin, json={})
            assert offboard.status_code == 200
            denied = await client.post(
                "/mcp", json=call, headers=mcp_headers(worker_token, child))
            assert denied.json()["error"]["code"] == -32006
            assert len(captured) == 1

    exchange_event = next(
        event for event in audit.events
        if event.get("outcome") == "agent_delegation_exchange")
    assert exchange_event["agent"] == "orchestrator"
    assert exchange_event["target"] == "worker"
    assert "calculate" not in json.dumps(exchange_event)


@pytest.mark.asyncio
@pytest.mark.parametrize("case,expected", [
    ("missing_scope", 403),
    ("wrong_actor", 403),
    ("wrong_session", 403),
    ("wrong_tenant", 403),
    ("expansion", 403),
    ("revoked", 403),
    ("invalid_body", 400),
    ("audit_failure", 503),
])
async def test_exchange_failure_paths_issue_no_child(build, tmp_path, case, expected):
    runtime, _ = phase_runtime(tmp_path)
    audit = Audit(fail=case == "audit_failure")
    app, deps, _, private_key = build(
        audit=audit, cfg_overrides={"require_tenant_claim": True})
    deps.runtime_security = runtime
    deps.action_policy = runtime.policy
    root = runtime.delegations.issue_root(
        tenant="acme", subject="orchestrator", session_id="orchestrator-session",
        capabilities=["calculate"],
    )
    if case == "revoked":
        runtime.delegations.revoke(root)
    subject = "other" if case == "wrong_actor" else "orchestrator"
    session = "other" if case == "wrong_session" else "orchestrator-session"
    tenant = "other" if case == "wrong_tenant" else "acme"
    scopes = "" if case == "missing_scope" else "mcp.delegate"
    headers = {
        "Authorization": "Bearer " + make_token(
            private_key, sub=subject, sid=session, tenant=tenant, scopes=scopes),
        "X-EvilGum-Delegation": root,
    }
    body = {
        "subject": "worker",
        "session_id": "worker-session",
        "capabilities": ["review" if case == "expansion" else "calculate"],
    }
    if case == "invalid_body":
        body["unexpected"] = True
    issued_before = len(runtime.delegations.issued)
    async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://gateway.test") as client:
        response = await client.post(
            "/security/delegations/exchange", headers=headers, json=body)
    assert response.status_code == expected
    assert "token" not in response.text
    assert len(runtime.delegations.issued) == issued_before
