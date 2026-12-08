"""Invisible gateway: identity-bound allowed values and the signed user header to the owner's server."""
import json
import time

import httpx
import jwt
import pytest

from interceptor.action_policy import ActionPolicyEngine, bind_identity
from interceptor.auth import AuthError, _public_user_claims
from tests.conftest import AUD, ISS
from tests.test_live_action_policy import live, _client, MCP  # noqa: F401  (fixture reuse)

TOOL = "calculate_math"


def own_data_policy(pattern="{claim:customer_id}", effect="allow"):
    rules = [{"effect": effect, "tenant": "default", "agent": "*", "tool": TOOL, "actions": ["call"],
              "resources": [{"customer": pattern}]}]
    if effect == "deny":
        rules.append({"effect": "allow", "tenant": "default", "agent": "*", "tool": TOOL, "actions": ["call"],
                      "resources": [{"customer": "*"}]})
    return {"enabled": True, "version": "own-data-1",
            "bindings": {TOOL: {"static_action": "call", "resources": {"customer": "customer"}}}, "rules": rules}


def test_identity_placeholders_bind_literally_and_fail_closed():
    assert bind_identity("orders/*", None) == "orders/*"
    assert bind_identity("{user}", {"user": "alice"}) == "alice"
    assert bind_identity("org-{claim:org}/{user}", {"user": "a", "claim:org": "7"}) == "org-7/a"
    # Identity values are literal: a wildcard in a claim never widens the rule.
    assert bind_identity("{user}", {"user": "*"}) == "[*]"
    assert bind_identity("{claim:org}", {}) is None
    assert bind_identity("{claim:org}", {"claim:org": ""}) is None
    assert bind_identity("{claim:bad claim}", {}) == "{claim:bad claim}"  # not a placeholder: literal text


def test_own_data_rule_allows_only_the_callers_own_value():
    engine = ActionPolicyEngine(own_data_policy())
    mine = {"claim:customer_id": "c-42"}
    assert engine.authorize("default", "u.reader." + "a" * 32, TOOL, {"customer": "c-42"}, identity=mine).allowed
    assert not engine.authorize("default", "u.reader." + "a" * 32, TOOL, {"customer": "c-43"}, identity=mine).allowed
    assert not engine.authorize("default", "u.reader." + "a" * 32, TOOL, {"customer": "*"}, identity=mine).allowed
    # No identity (an ordinary key, or the claim is missing): the rule never matches.
    assert not engine.authorize("default", "agent-1", TOOL, {"customer": "c-42"}).allowed
    assert not engine.authorize("default", "agent-1", TOOL, {"customer": "{claim:customer_id}"}).allowed
    wild = {"claim:customer_id": "c-*"}
    assert not engine.authorize("default", "u", TOOL, {"customer": "c-43"}, identity=wild).allowed
    assert engine.authorize("default", "u", TOOL, {"customer": "c-*"}, identity=wild).allowed


def test_identity_deny_rules_fail_closed_when_identity_is_missing():
    engine = ActionPolicyEngine(own_data_policy("{claim:banned}", effect="deny"))
    assert engine.authorize("default", "u", TOOL, {"customer": "x"}, identity={"claim:banned": "y"}).allowed
    assert not engine.authorize("default", "u", TOOL, {"customer": "y"}, identity={"claim:banned": "y"}).allowed
    assert not engine.authorize("default", "u", TOOL, {"customer": "x"}).allowed  # unknown: deny applies


@pytest.mark.parametrize("payload", [
    {"eg_identity": ["user"]},
    {"eg_identity": {"role": "admin"}},
    {"eg_identity": {"user": ""}},
    {"eg_identity": {"user": "a\nb"}},
    {"eg_identity": {"user": "x" * 257}},
    {"eg_identity": {"claim:" + str(i): "v" for i in range(17)}},
    {"eg_user": "not-a-jwt"},
    {"eg_user": "a.b.c" + "d" * 4100},
    {"eg_user": 5},
])
def test_malformed_identity_claims_refuse_the_token(payload):
    with pytest.raises(AuthError):
        _public_user_claims(payload)


def test_absent_identity_claims_are_empty():
    assert _public_user_claims({}) == ({}, "")
    assert _public_user_claims({"eg_identity": {"user": "u", "claim:org": "7"}, "eg_user": "a.b.c"}) == (
        {"user": "u", "claim:org": "7"}, "a.b.c")


def portal_token(priv, **extra):
    now = int(time.time())
    claims = {"sub": "u.reader." + "a" * 32, "scope": "mcp.read", "sid": "s-1", "iat": now, "exp": now + 60,
              "aud": AUD, "iss": ISS, "jti": "j-1"}
    claims.update(extra)
    return jwt.encode(claims, priv, algorithm="RS256")


@pytest.mark.asyncio
async def test_gateway_enforces_identity_values_and_relays_the_user_header(build, live):
    path, policy, runtime, records, effects, provider, _ = live
    seen = []

    def owner_server(request):
        seen.append(dict(request.headers))
        return provider(request)
    async with httpx.AsyncClient(transport=httpx.MockTransport(owner_server)) as upstream:
        app, deps, priv = await _client(build, live, upstream)
        deps.rbac._loader = None  # replaced below: this agent is a public end user
        roles = {("default", "u.reader." + "a" * 32): [TOOL], ("default", "agent-1"): [TOOL]}

        async def loader(tenant, agent):
            return roles.get((tenant, agent))
        deps.rbac._loader = loader
        policy.replace(own_data_policy())
        assertion = jwt.encode({"sub": "a" * 32}, "k" * 32, algorithm="HS256")  # opaque to the gateway
        user = {"Authorization": "Bearer " + portal_token(priv, eg_identity={"claim:customer_id": "c-42"},
                                                           eg_user=assertion), **MCP}

        def call(customer):
            return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": TOOL, "arguments": {"customer": customer}}}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            own = await client.post("/mcp", headers=user, json=call("c-42"))
            other = await client.post("/mcp", headers=user, json=call("c-43"))
            forged = {"Authorization": "Bearer " + portal_token(priv, eg_identity={"role": "admin"}), **MCP}
            refused = await client.post("/mcp", headers=forged, json=call("c-42"))
    assert "error" not in own.json(), own.json()
    assert other.json()["error"]["code"] == -32006
    assert refused.status_code == 401
    assert [e["params"]["arguments"]["customer"] for e in effects] == ["c-42"]  # the other call never left
    tool_calls = [h for h in seen if h.get("x-evilgum-user")]
    assert tool_calls and all(h["x-evilgum-user"] == assertion for h in tool_calls)
    assert all(portal_token(priv) not in json.dumps(h) for h in seen)  # the gateway's own token stays inside
