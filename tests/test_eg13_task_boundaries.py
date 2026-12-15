"""EG-13: principal, credential, task and conversation boundaries.

Protection state (taint, the private-data flag, saturation) is principal-wide
unless a call carries a *verified* task context: a task claim inside the
gateway-verified JWT. A client-chosen value (an MCP session id, a header, a
new conversation) never selects or resets a scope. Rate limits and revocation
stay principal-wide for task calls too. See docs/CONTAINMENT.md, "Boundaries".
"""
import json
import re
import time
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from interceptor.action_policy import ActionPolicyEngine
from interceptor.auth import AuthError, JwtVerifier
from interceptor.config import Capability
from interceptor.containment import private_scope
from tests.conftest import AUD, ISS, FakeUpstream, make_token

DOC = {"destinations": {"send_email": {"arguments": ["to"], "allow": ["*@corp.com", "partner.com"]}},
       "private_sources": ["read_inbox"],
       "after_private_read": {"allow": ["*@corp.com"]}}
SECRET = "Zq9-tenant-ledger-7781-XK"


def token(priv, *, sid="principal-1", jti=None, task=None, legacy=None, sub="agent-1"):
    now = int(time.time())
    claims = {"sub": sub, "scope": "mcp.read mcp.write", "sid": sid, "iat": now, "exp": now + 300,
              "aud": AUD, "iss": ISS, "jti": jti or "conv-" + str(time.monotonic_ns())}
    if task is not None:
        claims["eg_task"] = task
    if legacy is not None:
        claims["eg_legacy_sid"] = legacy
    return jwt.encode(claims, priv, algorithm="RS256")


def gateway(build, *, mode="value", tasks=True, rate_capacity=1000, rate_refill=500.0, taint=None, extra=None):
    caps = {"send_email": {Capability.NET_EGRESS}, "read_inbox": {Capability.SOURCE},
            "get_doc": {Capability.SOURCE}, "post_note": {Capability.NET_EGRESS}}

    def reply(sent):
        name = sent["params"]["name"]
        text = ("ledger " + SECRET) if name in ("read_inbox", "get_doc") else "ok"
        return {"jsonrpc": "2.0", "id": sent["id"], "result": {"content": [{"type": "text", "text": text}]}}
    upstream = FakeUpstream(reply)
    app, deps, up, priv = build(upstream=upstream, roles={"agent-1": ["*"], "agent-2": ["*"]},
                                rate_capacity=rate_capacity, rate_refill=rate_refill, taint=taint,
                                cfg_overrides={"capabilities": caps, "taint_mode": mode,
                                               "task_isolation": tasks, **(extra or {})},
                                action_policy=ActionPolicyEngine({"enabled": False, "version": "v1",
                                                                  "containment": DOC}))
    client = TestClient(app)
    counter = iter(range(1, 10_000))

    def call(bearer, tool, arguments, headers=None):
        body = {"jsonrpc": "2.0", "id": next(counter), "method": "tools/call",
                "params": {"name": tool, "arguments": arguments}}
        return client.post("/rpc", json=body, headers={"Authorization": "Bearer " + bearer, **(headers or {})})
    return client, call, up, priv, deps


def ok(response):
    return response.status_code == 200 and "result" in response.json()


def refused(response):
    return response.status_code in (200, 401, 403) and "result" not in (response.json() if response.content else {})


# ------------------------------------------------ conversations and client values

def test_parallel_conversations_on_one_principal_share_protection(build):
    client, call, up, priv, _ = gateway(build)
    with client:
        a, b = token(priv, jti="conversation-a"), token(priv, jti="conversation-b")
        assert ok(call(a, "read_inbox", {"folder": "x"}))
        assert refused(call(b, "send_email", {"to": "bob@partner.com", "body": "hi"}))   # private flag
        assert refused(call(b, "post_note", {"to": "a@corp.com", "body": SECRET}))       # value taint


@pytest.mark.parametrize("headers", [
    {"Mcp-Session-Id": "fresh-conversation"},
    {"X-EvilGum-Task": "egt_" + "a" * 43},
    {"X-EvilGum-Session": "other"},
    {"X-Evilgum-Workflow-Run-Id": "run-2"},
])
def test_client_chosen_identifiers_never_reset_protection(build, headers):
    client, call, up, priv, _ = gateway(build)
    with client:
        bearer = token(priv)
        assert ok(call(bearer, "read_inbox", {"folder": "x"}))
        up.called = False
        assert refused(call(bearer, "send_email", {"to": "bob@partner.com"}, headers))
        assert refused(call(token(priv), "post_note", {"to": "a@corp.com", "body": SECRET}, headers))
        assert up.called is False


def test_reconnect_with_a_fresh_token_keeps_principal_state(build):
    client, call, up, priv, _ = gateway(build)
    with client:
        assert ok(call(token(priv, jti="before"), "read_inbox", {"folder": "x"}))
    with TestClient(client.app) as again:                       # reconnect: new client, new token, same principal
        response = again.post("/rpc", headers={"Authorization": "Bearer " + token(priv, jti="after")},
                              json={"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                    "params": {"name": "send_email", "arguments": {"to": "bob@partner.com"}}})
        assert refused(response)


# ------------------------------------------------ verified task context

def test_signed_task_claims_isolate_sibling_tasks(build):
    client, call, up, priv, _ = gateway(build)
    with client:
        one, two = token(priv, task={"id": "task-1"}), token(priv, task={"id": "task-2"})
        assert ok(call(one, "read_inbox", {"folder": "x"}))
        assert ok(call(two, "send_email", {"to": "bob@partner.com", "body": SECRET}))     # sibling: isolated
        assert refused(call(one, "send_email", {"to": "bob@partner.com"}))                # own task: refused
        assert refused(call(token(priv), "send_email", {"to": "bob@partner.com"}))        # principal sees every task
        assert refused(call(token(priv), "post_note", {"to": "a@corp.com", "body": SECRET}))


def test_a_new_task_inherits_principal_history(build):
    client, call, up, priv, _ = gateway(build)
    with client:
        assert ok(call(token(priv), "read_inbox", {"folder": "x"}))                       # outside any task
        fresh = token(priv, task={"id": "task-new"})
        assert refused(call(fresh, "send_email", {"to": "bob@partner.com"}))
        assert refused(call(fresh, "post_note", {"to": "a@corp.com", "body": SECRET}))


def test_a_failed_task_leaves_its_state_with_the_principal(build):
    client, call, up, priv, _ = gateway(build)
    with client:
        assert ok(call(token(priv, task={"id": "task-failed"}), "get_doc", {"q": "x"}))
        # the task failed and was ended by the portal; a retry is a new task
        assert refused(call(token(priv), "post_note", {"to": "a@corp.com", "body": SECRET}))
        assert ok(call(token(priv, task={"id": "task-retry"}), "post_note", {"to": "a@corp.com", "body": "fine"}))


def test_approved_handoff_carries_the_source_task_state(build):
    client, call, up, priv, _ = gateway(build)
    with client:
        assert ok(call(token(priv, task={"id": "task-a"}), "read_inbox", {"folder": "x"}))
        handed = token(priv, task={"id": "task-b", "inherits": ["task-a"]})
        assert refused(call(handed, "send_email", {"to": "bob@partner.com"}))
        assert refused(call(handed, "post_note", {"to": "a@corp.com", "body": SECRET}))
        other = token(priv, task={"id": "task-c"})
        assert ok(call(other, "post_note", {"to": "a@corp.com", "body": SECRET}))


def test_coarse_mode_tasks_follow_the_same_boundaries(build):
    client, call, up, priv, _ = gateway(build, mode="coarse")
    with client:
        assert ok(call(token(priv, task={"id": "task-1"}), "get_doc", {"q": "x"}))
        assert ok(call(token(priv, task={"id": "task-2"}), "post_note", {"to": "a@corp.com"}))
        assert refused(call(token(priv, task={"id": "task-1"}), "post_note", {"to": "a@corp.com"}))
        assert refused(call(token(priv), "post_note", {"to": "a@corp.com"}))


def test_without_task_isolation_a_task_claim_changes_nothing(build):
    client, call, up, priv, _ = gateway(build, tasks=False)
    with client:
        assert ok(call(token(priv, task={"id": "task-1"}), "read_inbox", {"folder": "x"}))
        assert refused(call(token(priv, task={"id": "task-2"}), "send_email", {"to": "bob@partner.com"}))


def test_tasks_share_the_principal_rate_limit(build):
    client, call, up, priv, _ = gateway(build, rate_capacity=2, rate_refill=0.0)
    with client:
        assert ok(call(token(priv, task={"id": "task-1"}), "post_note", {"to": "a@corp.com"}))
        assert ok(call(token(priv, task={"id": "task-2"}), "post_note", {"to": "a@corp.com"}))
        third = call(token(priv, task={"id": "task-3"}), "post_note", {"to": "a@corp.com"})
        assert "Rate Limit" in third.json()["error"]["message"]


def test_different_principals_are_separate_scopes(build):
    """Data carried by the client itself from one principal or session to another is
    outside the guarantee (documented); the gateway does not join their state."""
    client, call, up, priv, _ = gateway(build)
    with client:
        assert ok(call(token(priv, sid="principal-1"), "read_inbox", {"folder": "x"}))
        assert ok(call(token(priv, sid="principal-2", sub="agent-2"), "send_email", {"to": "bob@partner.com"}))


def test_legacy_alias_keeps_state_written_before_the_principal_change(build):
    client, call, up, priv, _ = gateway(build)
    with client:
        assert ok(call(token(priv, sid="agent-1"), "read_inbox", {"folder": "x"}))       # old per-key scope
        moved = token(priv, sid="p.principal", legacy="agent-1")
        assert refused(call(moved, "send_email", {"to": "bob@partner.com"}))
        assert refused(call(moved, "post_note", {"to": "a@corp.com", "body": SECRET}))
        task = token(priv, sid="p.principal", legacy="agent-1", task={"id": "task-1"})
        assert refused(call(task, "send_email", {"to": "bob@partner.com"}))


def test_saturation_inside_a_task_blocks_principal_sinks(build):
    tiny = {"taint_max_tokens": 2, "taint_max_fingerprints": 2, "taint_fingerprints_per_byte": 0.0}
    client, call, up, priv, deps = gateway(build, extra=tiny)
    with client:
        assert ok(call(token(priv, task={"id": "task-1"}), "get_doc", {"q": "x"}))      # reply over budget
        assert refused(call(token(priv), "post_note", {"to": "a@corp.com", "body": "anything at all"}))
        assert refused(call(token(priv, task={"id": "task-1"}), "post_note", {"to": "a@corp.com", "body": "x" * 9}))
        assert ok(call(token(priv, task={"id": "task-2"}), "post_note", {"to": "a@corp.com", "body": "x" * 9}))


# ------------------------------------------------ the claim itself

@pytest.mark.parametrize("bad", [
    "task-1", {"id": ""}, {"id": "has space"}, {"id": "x" * 65}, {"id": "t", "inherits": "t0"},
    {"id": "t", "inherits": ["t"]}, {"id": "t", "inherits": ["a"] * 2}, {"id": "t", "inherits": [str(i) for i in range(9)]},
    {"id": "t", "extra": 1}, {"id": 5},
])
def test_malformed_task_claims_are_refused(cfg, rsa_keys, bad):
    priv, _ = rsa_keys
    with pytest.raises(AuthError):
        JwtVerifier(cfg).verify(token(priv, task=bad))


@pytest.mark.parametrize("bad", ["", 5, "x" * 513])
def test_malformed_legacy_alias_is_refused(cfg, rsa_keys, bad):
    priv, _ = rsa_keys
    with pytest.raises(AuthError):
        JwtVerifier(cfg).verify(token(priv, legacy=bad))


def test_task_claim_never_changes_session_or_quota_scope(cfg, rsa_keys):
    priv, _ = rsa_keys
    principal = JwtVerifier(cfg).verify(token(priv, task={"id": "task-1", "inherits": ["task-0"]}))
    plain = JwtVerifier(cfg).verify(token(priv))
    assert principal.task_id == "task-1" and principal.task_inherits == ("task-0",)
    assert principal.session_id == plain.session_id == "principal-1"     # revocation key
    assert principal.scope_id == plain.scope_id                         # rate-limit key
    assert principal.taint_scope(True) != plain.taint_scope(True)
    assert principal.taint_scope(False) == plain.scope_id               # isolation off: principal scope


# ------------------------------------------------ durable engine

@pytest.mark.asyncio
async def test_durable_engine_routes_task_scopes(tmp_path):
    import fakeredis.aioredis
    from interceptor.config import PolicyConfig
    from interceptor.durable_state import DurableState, DurableTaintEngine
    from interceptor.taint import TaintLevel, task_scoped
    from interceptor.auth import Principal
    cfg = PolicyConfig(taint_mode="value", task_isolation=True,
                       capabilities={"read": {Capability.SOURCE}, "send": {Capability.NET_EGRESS}})
    engine = task_scoped(DurableTaintEngine(cfg, DurableState(tmp_path / "s.db"), fakeredis.aioredis.FakeRedis()), cfg)
    one = Principal(agent_id="a", session_id="p", task_id="t1").taint_scope(True)
    two = Principal(agent_id="a", session_id="p", task_id="t2").taint_scope(True)
    top = Principal(agent_id="a", session_id="p").taint_scope(True)
    await engine.capture_source_output(one, {"content": [{"type": "text", "text": SECRET}]}, source_tool="read")
    assert await engine.evaluate_tool_call(two, "send", {"body": SECRET})
    assert not await engine.evaluate_tool_call(one, "send", {"body": SECRET})
    assert not await engine.evaluate_tool_call(top, "send", {"body": SECRET})
    await engine.mark_tainted(private_scope(one))
    assert await engine.get_level(private_scope(top)) == TaintLevel.TAINTED
    assert await engine.get_level(private_scope(two)) == TaintLevel.CLEAN


# ------------------------------------------------ the documented boundary

def test_containment_doc_states_the_boundaries():
    text = (Path(__file__).resolve().parents[1] / "docs" / "CONTAINMENT.md").read_text(encoding="utf-8")
    section = text.split("## Boundaries", 1)[1].split("\n## ", 1)[0]
    for word in ("Principal", "Credential", "Task", "Conversation", "rotation", "reconnect",
                 "handoff", "failed", "Outside the guarantee", "between separate sessions",
                 "eg_task", "Mcp-Session-Id"):
        assert word in section, word
    assert re.search(r"quotas?.{0,80}principal", section, re.S | re.I)
    assert re.search(r"revocation.{0,80}principal", section, re.S | re.I)
