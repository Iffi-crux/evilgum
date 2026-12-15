"""EG-11: MCP 2026-07-28 standard headers on both sides of the gateway.

Outbound, Mcp-Method, Mcp-Name and the schema-defined Mcp-Param-* headers are
derived from the validated message (never copied from the client) and encoded
as the specification requires. Inbound, a modern request whose headers are
missing or disagree with its body is refused with HTTP 400 and JSON-RPC -32020
before anything reaches the upstream. The test upstream is strict: it refuses
any modern request whose headers do not match its body.
"""
import json

import httpx
import pytest

from interceptor.mcp_transport import CAPABILITIES_KEY, LEGACY_VERSION, MODERN_VERSION, VERSION_KEY
from interceptor.resource_policy import compute_prompt_hash, compute_resource_hash
from interceptor.schema_lock import compute_hash
from tests.conftest import make_token
from tests.mcp_headers import encode, routing_headers
from tests.strict_mcp_upstream import StrictUpstream, tool

LOOKUP = tool("lookup", {"q": {"type": "string"}})
REGIONAL = tool("regional", {"region": {"type": "string", "x-mcp-header": "Region"},
                             "limit": {"type": "integer", "x-mcp-header": "Limit"},
                             "options": {"type": "object", "properties": {
                                 "verbose": {"type": "boolean", "x-mcp-header": "Verbose"}}},
                             "q": {"type": "string"}})
INVALID_MAPPING = tool("ratio_tool", {"ratio": {"type": "number", "x-mcp-header": "Ratio"}})
UNICODE_TOOL = tool("météo", {"city": {"type": "string"}})
# Resource URIs that reach the upstream are always valid ASCII URIs (resource_policy.valid_uri),
# so their Mcp-Name is plain; tool and prompt names exercise the Base64 form.
README = {"uri": "repo://docs/readme?lang=de", "name": "readme", "description": "Readme"}
PADDED_PROMPT = {"name": " padded", "description": "Prompt with a leading space", "arguments": []}
TOOLS = [LOOKUP, REGIONAL, INVALID_MAPPING, UNICODE_TOOL]
PAIRS = [(LEGACY_VERSION, LEGACY_VERSION), (MODERN_VERSION, LEGACY_VERSION),
         (LEGACY_VERSION, MODERN_VERSION), (MODERN_VERSION, MODERN_VERSION)]
MODERN_ONLY = ("resultType", "cacheScope", "ttlMs")
# Requests are sent exactly as written: these tests remove or alter headers.
pytestmark = pytest.mark.raw_mcp_headers


class Client:
    def __init__(self, http, priv, version):
        self.http, self.priv, self.version, self.next_id = http, priv, version, 0

    def body(self, method, **params):
        self.next_id += 1
        body = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": dict(params)}
        if self.version == MODERN_VERSION:
            body["params"]["_meta"] = {VERSION_KEY: MODERN_VERSION, CAPABILITIES_KEY: {}}
        return body

    def headers(self, body, *, standard=True, extra=None, sub="agent-1"):
        headers = {"Authorization": "Bearer " + make_token(self.priv, sub=sub),
                   "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": self.version}
        if standard and self.version == MODERN_VERSION:
            headers.update(routing_headers(body))
        headers.update(extra or {})
        return headers

    async def send(self, body, **options):
        return await self.http.post("/mcp", json=body, headers=self.headers(body, **options))

    async def rpc(self, method, **params):
        return await self.send(self.body(method, **params))


@pytest.fixture
def gateway(build):
    async def _gateway(client_version, upstream_version, *, sse=False, tools=TOOLS, resources=(), prompts=()):
        upstream = StrictUpstream(tools=tools, resources=resources, prompts=prompts, sse=sse)
        up = httpx.AsyncClient(transport=upstream.transport())
        app, deps, _, priv = build(roles={"agent-1": [t["name"] for t in tools] + ["resource:*", "resource-template:*", "prompt:*"]}, upstream=up,
                                   schema_locks={t["name"]: compute_hash(t) for t in tools},
                                   cfg_overrides={"mcp_upstream_protocol_version": upstream_version})
        deps.schema_lock.prompt_locks.update({p["name"]: compute_prompt_hash(p) for p in prompts})
        deps.schema_lock.resource_locks.update({r["uri"]: compute_resource_hash(r) for r in resources})
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway")
        return Client(http, priv, client_version), deps, upstream
    return _gateway


@pytest.mark.asyncio
@pytest.mark.parametrize("sse", [False, True], ids=["json", "finite-sse"])
@pytest.mark.parametrize("client_version,upstream_version", PAIRS)
async def test_every_version_pair_lists_and_calls_with_derived_headers(gateway, client_version, upstream_version, sse):
    client, _, upstream = await gateway(client_version, upstream_version, sse=sse)
    if client_version == LEGACY_VERSION:
        init = await client.rpc("initialize", protocolVersion=LEGACY_VERSION, capabilities={},
                                clientInfo={"name": "t", "version": "1"})
        assert init.status_code == 200, init.text
        assert init.json()["result"]["capabilities"] == {"tools": {"listChanged": False}}
        assert (await client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})).status_code == 202
    listing = await client.rpc("tools/list")
    assert listing.status_code == 200, listing.text
    result = listing.json()["result"]
    names = {t["name"] for t in result["tools"]}
    assert {"lookup", "regional", "météo"} <= names
    if client_version == MODERN_VERSION:
        assert result["resultType"] == "complete"
        assert (result["cacheScope"], result["ttlMs"]) == ("private", 0)
    else:
        assert not set(MODERN_ONLY) & set(result)
    call = await client.rpc("tools/call", name="lookup", arguments={"q": "x"})
    assert call.status_code == 200, call.text
    assert call.json()["result"]["content"][0]["text"] == "called lookup"
    assert upstream.header_errors == []
    if upstream_version == MODERN_VERSION:
        for headers, message in upstream.requests:
            assert headers["mcp-method"] == message["method"]
        assert upstream.headers_of("tools/call")[-1]["mcp-name"] == "lookup"
    else:
        assert all("mcp-method" not in h and "mcp-name" not in h for h, _ in upstream.requests)


@pytest.mark.asyncio
@pytest.mark.parametrize("client_version", [LEGACY_VERSION, MODERN_VERSION])
async def test_names_outside_plain_ascii_are_base64_encoded_outbound(gateway, client_version):
    client, _, upstream = await gateway(client_version, MODERN_VERSION, resources=[README], prompts=[PADDED_PROMPT])
    for method in ("tools/list", "resources/list", "prompts/list"):
        assert (await client.rpc(method)).status_code == 200
    for method, params in (("tools/call", {"name": "météo", "arguments": {"city": "Köln"}}),
                           ("resources/read", {"uri": README["uri"]}),
                           ("prompts/get", {"name": " padded", "arguments": {}})):
        response = await client.rpc(method, **params)
        assert "result" in response.json(), response.text
    assert upstream.header_errors == []
    assert upstream.headers_of("tools/call")[-1]["mcp-name"] == encode("météo")
    assert upstream.headers_of("tools/call")[-1]["mcp-name"].startswith("=?base64?")
    assert upstream.headers_of("resources/read")[-1]["mcp-name"] == encode(README["uri"])
    assert upstream.headers_of("prompts/get")[-1]["mcp-name"] == "=?base64?IHBhZGRlZA==?="


MISMATCHES = {
    "missing-method": lambda h: h.pop("Mcp-Method"),
    "wrong-method": lambda h: h.update({"Mcp-Method": "tools/list"}),
    "missing-name": lambda h: h.pop("Mcp-Name"),
    "wrong-name": lambda h: h.update({"Mcp-Name": "regional"}),
    "bad-base64": lambda h: h.update({"Mcp-Name": "=?base64?***?="}),
    "non-utf8-base64": lambda h: h.update({"Mcp-Name": "=?base64?/w==?="}),
    "wrong-case-name": lambda h: h.update({"Mcp-Name": "LOOKUP"}),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("mutation", sorted(MISMATCHES))
async def test_modern_ingress_header_mismatch_is_refused_before_forwarding(gateway, mutation):
    client, _, upstream = await gateway(MODERN_VERSION, LEGACY_VERSION)
    assert (await client.rpc("tools/list")).status_code == 200
    before = len(upstream.requests)
    body = client.body("tools/call", name="lookup", arguments={"q": "x"})
    headers = client.headers(body)
    MISMATCHES[mutation](headers)
    response = await client.http.post("/mcp", json=body, headers=headers)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020
    assert response.json()["id"] == body["id"]
    assert len(upstream.requests) == before


@pytest.mark.asyncio
async def test_duplicate_and_control_character_headers_are_refused(gateway):
    client, _, upstream = await gateway(MODERN_VERSION, LEGACY_VERSION)
    body = client.body("tools/list")
    base = client.headers(body)
    duplicated = [(k, v) for k, v in base.items()] + [("Mcp-Method", "tools/list")]
    response = await client.http.post("/mcp", content=json.dumps(body),
                                      headers=duplicated + [("Content-Type", "application/json")])
    assert response.status_code == 400 and response.json()["error"]["code"] == -32020
    read = client.body("tools/call", name="lookup", arguments={})
    response = await client.http.post("/mcp", json=read,
                                      headers=client.headers(read, extra={"Mcp-Name": "look\x7fup"}))
    assert response.status_code == 400 and response.json()["error"]["code"] == -32020
    assert upstream.requests == []


@pytest.mark.asyncio
async def test_encoded_names_are_decoded_before_comparison(gateway):
    client, _, upstream = await gateway(MODERN_VERSION, LEGACY_VERSION)
    assert (await client.rpc("tools/list")).status_code == 200
    body = client.body("tools/call", name="lookup", arguments={"q": "x"})
    response = await client.send(body, extra={"Mcp-Name": "=?base64?bG9va3Vw?="})
    assert response.status_code == 200, response.text
    body = client.body("tools/call", name="météo", arguments={})
    assert (await client.send(body)).status_code == 200


@pytest.mark.asyncio
async def test_legacy_request_with_contradicting_routing_header_is_refused(gateway):
    client, _, upstream = await gateway(LEGACY_VERSION, LEGACY_VERSION)
    body = client.body("tools/list")
    response = await client.send(body, extra={"Mcp-Method": "tools/call"})
    assert response.status_code == 400 and response.json()["error"]["code"] == -32020
    assert upstream.requests == []
    assert (await client.send(client.body("tools/list"), extra={"Mcp-Method": "tools/list"})).status_code == 200


DROP = object()


def regional_args(**overrides):
    arguments = {"q": "x", "region": "eu-west", "limit": 5, "options": {"verbose": True}, **overrides}
    return {k: v for k, v in arguments.items() if v is not DROP}


def param_headers(region="eu-west", limit="5", verbose="true"):
    headers = {"Mcp-Param-Region": region, "Mcp-Param-Limit": limit, "Mcp-Param-Verbose": verbose}
    return {k: v for k, v in headers.items() if v is not None}


@pytest.mark.asyncio
@pytest.mark.parametrize("client_version", [LEGACY_VERSION, MODERN_VERSION])
async def test_schema_defined_parameter_headers_are_derived_for_a_modern_upstream(gateway, client_version):
    client, _, upstream = await gateway(client_version, MODERN_VERSION)
    assert (await client.rpc("tools/list")).status_code == 200
    arguments = regional_args(region="São Paulo", limit=DROP)
    body = client.body("tools/call", name="regional", arguments=arguments)
    extra = param_headers(region=encode("São Paulo"), limit=None) if client_version == MODERN_VERSION else {}
    response = await client.send(body, extra=extra)
    assert "result" in response.json(), response.text
    sent = upstream.headers_of("tools/call")[-1]
    assert sent["mcp-param-region"] == encode("São Paulo")
    assert sent["mcp-param-verbose"] == "true"
    assert "mcp-param-limit" not in sent  # absent values are omitted
    assert upstream.header_errors == []


PARAM_MISMATCHES = {
    "missing": ({}, param_headers(region=None)),
    "different": ({}, param_headers(region="us-east")),
    "integer": ({}, param_headers(limit="6")),
    "boolean": ({}, param_headers(verbose="True")),
    "unexpected": ({"region": DROP}, param_headers()),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", sorted(PARAM_MISMATCHES))
async def test_modern_client_parameter_header_mismatch_is_refused(gateway, case):
    client, _, upstream = await gateway(MODERN_VERSION, LEGACY_VERSION)
    assert (await client.rpc("tools/list")).status_code == 200
    before = len(upstream.requests)
    overrides, headers = PARAM_MISMATCHES[case]
    body = client.body("tools/call", name="regional", arguments=regional_args(**overrides))
    response = await client.send(body, extra=headers)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020
    assert len(upstream.requests) == before
    # Matching headers (numeric comparison for integers) are accepted.
    body = client.body("tools/call", name="regional", arguments=regional_args(limit=5))
    assert (await client.send(body, extra=param_headers(limit="5"))).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("client_version,upstream_version", PAIRS)
async def test_invalid_header_mapping_is_unavailable_only_in_modern_contexts(gateway, client_version, upstream_version):
    client, _, upstream = await gateway(client_version, upstream_version)
    listed = {t["name"] for t in (await client.rpc("tools/list")).json()["result"]["tools"]}
    call = await client.rpc("tools/call", name="ratio_tool", arguments={"ratio": 0.5})
    modern = MODERN_VERSION in (client_version, upstream_version)
    if modern:
        assert "ratio_tool" not in listed
        assert "error" in call.json()
        assert not upstream.headers_of("tools/call")
    else:
        assert "ratio_tool" in listed
        assert call.json()["result"]["content"][0]["text"] == "called ratio_tool"
