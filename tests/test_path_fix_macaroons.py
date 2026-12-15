"""Macaroon caveats are enforced on the request path, not just signature-checked."""
import time

import pytest
from fastapi.testclient import TestClient

from mesh.sidecar import Macaroon, MacaroonEvaluator, SecurityError
from tests.conftest import make_token

ROOT = b"a-strong-root-key-32bytes-xxxxxx"


def token(*caveats):
    return Macaroon.mint(ROOT, "cap-1", list(caveats)).serialize()


def rpc(client, priv, name, arguments=None, macaroon=None, tenant=None, rid=1):
    headers = {"Authorization": "Bearer " + make_token(priv, tenant=tenant)}
    if macaroon is not None:
        headers["x-mcp-macaroon"] = macaroon
    return client.post("/rpc", headers=headers, json={
        "jsonrpc": "2.0", "id": rid, "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}}}).json()


@pytest.fixture
def gateway(build):
    app, deps, up, priv = build(roles={"agent-1": ["read_file", "calculate_math", "execute_bash"]})
    with TestClient(app) as client:
        yield client, up, priv


def denied(response):
    return response.get("error", {}).get("code") == -32004


def test_matching_caveats_authorize_and_forward(gateway):
    client, up, priv = gateway
    mac = token("tool=read_file", "tenant=default", "agent=agent-1",
                f"expires={int(time.time()) + 300}", "action=read")
    assert "result" in rpc(client, priv, "read_file", macaroon=mac)
    assert up.called


@pytest.mark.parametrize("caveats,name", [
    (("tool=read_file",), "calculate_math"),                         # wrong tool
    (("tools=read_file|calculate_math", "tools=read_file"), "calculate_math"),  # attenuated away
    (("tenant=acme",), "read_file"),                                  # wrong tenant
    (("workspace=acme",), "read_file"),
    (("agent=someone-else",), "read_file"),
    (("expires=1",), "read_file"),                                    # expired
    ((f"not_before={int(time.time()) + 3600}",), "read_file"),        # not yet valid
    (("time_limit=3600",), "read_file"),                              # unknown caveat
    (("allowed_tools=read_file", "scope=admin"), "read_file"),        # unknown alongside known
    (("expires=tomorrow",), "read_file"),                             # malformed expiry
    (("action=read",), "execute_bash"),                               # sink needs write
    (("action=deny",), "read_file"),
    (("resource=/data",), "read_file"),                               # no resource named: unprovable
])
def test_unmet_or_unknown_caveat_denies_before_upstream(gateway, caveats, name):
    client, up, priv = gateway
    response = rpc(client, priv, name, macaroon=token(*caveats))
    assert denied(response), response
    assert not up.called


def test_tenant_caveat_is_bound_to_the_jwt_tenant(build):
    app, deps, up, priv = build(roles={("acme", "agent-1"): ["read_file"]})
    with TestClient(app) as client:
        assert "result" in rpc(client, priv, "read_file", macaroon=token("tenant=acme"), tenant="acme")
        up.called = False
        assert denied(rpc(client, priv, "read_file", macaroon=token("tenant=acme"), tenant="globex"))
    assert not up.called


def test_resource_caveat_scopes_path_arguments(gateway):
    client, up, priv = gateway
    mac = token("resource=/data")
    assert "result" in rpc(client, priv, "read_file", {"path": "/data/reports/q1.csv"}, macaroon=mac)
    up.called = False
    assert denied(rpc(client, priv, "read_file", {"path": "/database/secrets"}, macaroon=mac))
    assert "error" in rpc(client, priv, "read_file", {"path": "/data/../etc/passwd"}, macaroon=mac)
    assert not up.called


def test_forged_caveat_still_fails_signature(gateway):
    client, up, priv = gateway
    mac = Macaroon.mint(ROOT, "cap-1", ["tool=read_file"])
    forged = Macaroon(mac.identifier, ["tool=execute_bash"], mac.signature).serialize()
    assert denied(rpc(client, priv, "execute_bash", macaroon=forged))
    assert not up.called


def test_denial_names_the_unmet_caveat(gateway):
    client, _, priv = gateway
    message = rpc(client, priv, "read_file", macaroon=token("expires=1"))["error"]["message"]
    assert "expired" in message


def test_tool_scoped_capability_never_authorizes_non_tool_reads():
    ev = MacaroonEvaluator(ROOT)
    with pytest.raises(SecurityError):
        ev.authorize(token("tool=read_file"), tool=None, tenant="default", agent="a",
                     method="resources/read", arguments={"uri": "file:///x"})
    ev.authorize(token("resource=/docs"), tool=None, tenant="default", agent="a",
                 method="resources/read", arguments={"uri": "/docs/a.md"}, privilege="read")


def test_attenuation_takes_the_tightest_expiry():
    ev = MacaroonEvaluator(ROOT)
    now = 1_000_000
    mac = Macaroon.mint(ROOT, "id", [f"expires={now + 3600}"]).attenuate(f"expires={now + 10}")
    ev.authorize(mac.serialize(), tool="t", tenant="default", agent="a", now=now)
    with pytest.raises(SecurityError):
        ev.authorize(mac.serialize(), tool="t", tenant="default", agent="a", now=now + 11)
    # Re-adding a later expiry cannot widen it.
    wider = mac.attenuate(f"expires={now + 99999}")
    with pytest.raises(SecurityError):
        ev.authorize(wider.serialize(), tool="t", tenant="default", agent="a", now=now + 11)
