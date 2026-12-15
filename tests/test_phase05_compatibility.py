"""Phase 5: MCP client, version and schema compatibility at the gateway boundary."""
from copy import deepcopy
import hashlib
import json

import httpx
import pytest

from interceptor.mcp_transport import (
    CAPABILITIES_KEY,
    LEGACY_VERSION,
    MODERN_VERSION,
    VERSION_KEY,
)
from interceptor.config import load_policy
from interceptor.schema_lock import SchemaLock, compute_hash
from tests.conftest import make_token


def auth_headers(priv, version=MODERN_VERSION):
    return {
        "Authorization": "Bearer " + make_token(priv),
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": version,
    }


def modern_request(method, request_id=1, **params):
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": {
            **params,
            "_meta": {
                VERSION_KEY: MODERN_VERSION,
                CAPABILITIES_KEY: {},
                "io.modelcontextprotocol/clientInfo": {
                    "name": "evilgum-phase-5-client",
                    "version": "1.0",
                },
            },
        },
    }


def tool_definition(*, output_schema=None, annotations=None):
    tool = {
        "name": "calculate_math",
        "description": "Add two integers.",
        "inputSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
            "required": ["a", "b"],
            "additionalProperties": False,
        },
    }
    if output_schema is not None:
        tool["outputSchema"] = output_schema
    if annotations is not None:
        tool["annotations"] = annotations
    return tool


@pytest.mark.asyncio
async def test_modern_discovery_is_local_private_and_tools_only(build):
    app, _, upstream, priv = build()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        response = await client.post(
            "/mcp", json=modern_request("server/discover"), headers=auth_headers(priv)
        )
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["supportedVersions"] == [MODERN_VERSION, LEGACY_VERSION]
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["cacheScope"] == "private"
    assert result["resultType"] == "complete"
    assert not upstream.called


@pytest.mark.asyncio
async def test_unsupported_version_is_structured_and_never_forwarded(build):
    app, _, upstream, priv = build()
    request = modern_request("tools/list")
    request["params"]["_meta"][VERSION_KEY] = "2099-01-01"
    headers = auth_headers(priv, "2099-01-01")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        response = await client.post("/mcp", json=request, headers=headers)
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == -32022
    assert error["data"] == {
        "supported": [MODERN_VERSION, LEGACY_VERSION], "requested": "2099-01-01"
    }
    assert not upstream.called


@pytest.mark.asyncio
@pytest.mark.parametrize("mutation", ["missing_meta", "missing_caps", "bad_client", "mismatch", "continuation"])
async def test_malformed_modern_metadata_fails_closed(build, mutation):
    app, _, upstream, priv = build()
    request = modern_request("tools/list")
    headers = auth_headers(priv)
    if mutation == "missing_meta":
        request["params"].pop("_meta")
    elif mutation == "missing_caps":
        request["params"]["_meta"].pop(CAPABILITIES_KEY)
    elif mutation == "bad_client":
        request["params"]["_meta"]["io.modelcontextprotocol/clientInfo"] = {"name": "x"}
    elif mutation == "mismatch":
        headers["MCP-Protocol-Version"] = LEGACY_VERSION
    else:
        request["params"]["requestState"] = {"opaque": True}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        response = await client.post("/mcp", json=request, headers=headers)
    assert response.status_code == 400
    assert not upstream.called


@pytest.mark.asyncio
async def test_modern_client_bridges_to_legacy_upstream_without_credentials(build):
    tool = tool_definition()
    captured = []

    async def handler(request):
        captured.append(request)
        sent = __import__("json").loads(request.content)
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": sent["id"], "result": {"tools": [tool]}
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream:
        app, _, _, priv = build(
            roles={"agent-1": ["calculate_math"]}, upstream=upstream,
            schema_locks={"calculate_math": compute_hash(tool)},
        )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            response = await client.post(
                "/mcp", json=modern_request("tools/list"), headers=auth_headers(priv)
            )
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["tools"] == [tool]
    assert result["resultType"] == "complete"
    assert result["cacheScope"] == "private" and result["ttlMs"] == 0
    sent = __import__("json").loads(captured[0].content)
    assert "_meta" not in sent["params"]
    assert captured[0].headers["mcp-protocol-version"] == LEGACY_VERSION
    assert "authorization" not in captured[0].headers


@pytest.mark.asyncio
async def test_legacy_client_bridges_to_modern_stateless_upstream(build):
    tool = tool_definition()
    captured = []

    async def handler(request):
        captured.append(request)
        sent = __import__("json").loads(request.content)
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": sent["id"], "result": {
                "tools": [tool], "resultType": "complete", "cacheScope": "private",
                "ttlMs": 60, "_meta": {"upstream": "private"},
            }
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream:
        app, _, _, priv = build(
            roles={"agent-1": ["calculate_math"]}, upstream=upstream,
            schema_locks={"calculate_math": compute_hash(tool)},
            cfg_overrides={"mcp_upstream_protocol_version": MODERN_VERSION},
        )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            init = await client.post("/mcp", json={
                "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": LEGACY_VERSION, "capabilities": {},
                    "clientInfo": {"name": "legacy-test", "version": "1.0"},
                }}, headers={
                    "Authorization": "Bearer " + make_token(priv),
                    "Accept": "application/json, text/event-stream",
                })
            initialized = await client.post("/mcp", json={
                "jsonrpc": "2.0", "method": "notifications/initialized", "params": {}
            }, headers=auth_headers(priv, LEGACY_VERSION))
            listing = await client.post("/mcp", json={
                "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}
            }, headers=auth_headers(priv, LEGACY_VERSION))
    assert init.status_code == 200
    assert init.json()["result"]["protocolVersion"] == LEGACY_VERSION
    assert initialized.status_code == 202 and initialized.content == b""
    assert len(captured) == 1
    sent = __import__("json").loads(captured[0].content)
    assert sent["params"]["_meta"] == {VERSION_KEY: MODERN_VERSION, CAPABILITIES_KEY: {}}
    assert captured[0].headers["mcp-protocol-version"] == MODERN_VERSION
    result = listing.json()["result"]
    assert result == {"tools": [tool]}


@pytest.mark.asyncio
async def test_invalid_modern_upstream_result_fails_closed_before_downgrade(build):
    async def handler(request):
        sent = __import__("json").loads(request.content)
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": sent["id"], "result": {"tools": []}
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream:
        app, _, _, priv = build(
            upstream=upstream,
            cfg_overrides={"mcp_upstream_protocol_version": MODERN_VERSION},
        )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            response = await client.post("/mcp", json={
                "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}
            }, headers=auth_headers(priv, LEGACY_VERSION))
    assert response.status_code == 502
    assert response.json()["error"]["code"] == -32603


def test_output_schema_and_annotations_are_pinned_and_validated():
    output_schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {"total": {"type": "integer"}},
        "required": ["total"],
        "additionalProperties": False,
    }
    tool = tool_definition(output_schema=output_schema, annotations={"readOnlyHint": True})
    lock = SchemaLock({tool["name"]: compute_hash(tool)})
    assert lock.check(tool).ok
    assert lock.check_output(tool["name"], {"structuredContent": {"total": 5}}).ok
    assert not lock.check_output(tool["name"], {"structuredContent": {"total": "5"}}).ok
    assert not lock.check_output(tool["name"], {"content": []}).ok

    changed_annotation = deepcopy(tool)
    changed_annotation["annotations"] = {"readOnlyHint": False}
    assert not lock.check(changed_annotation).ok
    assert tool["name"] in lock.quarantined


def test_existing_pin_hash_is_preserved_when_modern_optional_fields_are_absent():
    tool = tool_definition()
    previous_surface = {
        "name": tool["name"], "description": tool["description"],
        "inputSchema": tool["inputSchema"],
    }
    previous_hash = hashlib.sha256(json.dumps(
        previous_surface, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    assert compute_hash(tool) == previous_hash


def test_unknown_upstream_protocol_version_fails_configuration(monkeypatch, tmp_path):
    monkeypatch.setenv("MCP_UPSTREAM_PROTOCOL_VERSION", "2099-01-01")
    with pytest.raises(ValueError, match="MCP_UPSTREAM_PROTOCOL_VERSION"):
        load_policy(str(tmp_path / "missing-config.yaml"))


@pytest.mark.asyncio
async def test_invalid_structured_tool_output_is_blocked_at_gateway(build):
    output_schema = {
        "type": "object",
        "properties": {"total": {"type": "integer"}},
        "required": ["total"],
        "additionalProperties": False,
    }
    tool = tool_definition(output_schema=output_schema)

    async def handler(request):
        sent = __import__("json").loads(request.content)
        if sent["method"] == "tools/list":
            result = {"tools": [tool]}
        else:
            result = {"content": [], "structuredContent": {"total": "not-an-integer"}}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": sent["id"], "result": result})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream:
        app, _, _, priv = build(
            roles={"agent-1": ["calculate_math"]}, upstream=upstream,
            schema_locks={"calculate_math": compute_hash(tool)},
        )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            listing = await client.post("/mcp", json={
                "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}
            }, headers=auth_headers(priv, LEGACY_VERSION))
            call = await client.post("/mcp", json={
                "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                    "name": "calculate_math", "arguments": {"a": 2, "b": 3}
                }}, headers=auth_headers(priv, LEGACY_VERSION))
    assert listing.status_code == 200
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32002
    assert "output" in call.json()["error"]["message"].lower()
