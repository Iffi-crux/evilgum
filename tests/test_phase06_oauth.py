"""Phase 6: OAuth 2.1 protected-resource and real-client integration tests."""
import asyncio
import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from mcp import ClientSession
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientMetadata

from interceptor.config import load_policy
from interceptor.auth import JwtVerifier
from interceptor.mcp_transport import LEGACY_VERSION
from interceptor.schema_lock import compute_hash
from tests.conftest import make_token


RESOURCE = "https://gateway.test/mcp"
ISSUER = "https://auth.test"
BASE_SCOPE = "mcp:tools"
WRITE_SCOPE = "tools:calculate"


def oauth_overrides(**extra):
    values = {
        "jwt_audience": RESOURCE,
        "jwt_issuer": ISSUER,
        "oauth_protected_resource_enabled": True,
        "oauth_resource_uri": RESOURCE,
        "oauth_authorization_servers": (ISSUER,),
        "oauth_scopes_supported": {BASE_SCOPE, WRITE_SCOPE},
        "oauth_base_scopes": {BASE_SCOPE},
        "oauth_tool_scopes": {"calculate_math": {WRITE_SCOPE}},
    }
    values.update(extra)
    return values


def modern_discovery():
    version = "2026-07-28"
    return {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
    }}}


def mcp_headers(token=None, version="2026-07-28"):
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": version}
    if token:
        headers["Authorization"] = "Bearer " + token
    return headers


@pytest.mark.asyncio
async def test_protected_resource_metadata_is_public_exact_and_host_independent(build):
    app, _, _, _ = build(cfg_overrides=oauth_overrides())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://attacker.test") as client:
        response = await client.get("/.well-known/oauth-protected-resource/mcp",
            headers={"Host": "attacker.test"})
        unknown = await client.get("/.well-known/oauth-protected-resource/other")
    assert response.status_code == 200
    assert response.json() == {
        "resource": RESOURCE,
        "authorization_servers": [ISSUER],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [BASE_SCOPE, WRITE_SCOPE],
    }
    assert response.headers["cache-control"] == "public, max-age=300"
    assert unknown.status_code == 404
    assert "attacker.test" not in response.text


@pytest.mark.asyncio
async def test_missing_invalid_audience_and_missing_base_scope_get_oauth_challenges(build):
    app, _, upstream, priv = build(cfg_overrides=oauth_overrides())
    metadata = "https://gateway.test/.well-known/oauth-protected-resource/mcp"
    wrong_audience = make_token(priv, aud="https://other.test/mcp", iss=ISSUER, scopes=BASE_SCOPE)
    wrong_issuer = make_token(priv, aud=RESOURCE, iss="https://other-issuer.test", scopes=BASE_SCOPE)
    missing_scope = make_token(priv, aud=RESOURCE, iss=ISSUER)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://gateway.test") as client:
        missing = await client.post("/mcp", json=modern_discovery(), headers=mcp_headers())
        wrong = await client.post("/mcp", json=modern_discovery(), headers=mcp_headers(wrong_audience))
        wrong_iss = await client.post("/mcp", json=modern_discovery(), headers=mcp_headers(wrong_issuer))
        scoped = await client.post("/mcp", json=modern_discovery(), headers=mcp_headers(missing_scope))
        query = await client.post("/mcp?access_token=never-accepted", json=modern_discovery(), headers=mcp_headers())
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == (
        f'Bearer resource_metadata="{metadata}", scope="{BASE_SCOPE}"')
    assert wrong.status_code == 401 and 'error="invalid_token"' in wrong.headers["www-authenticate"]
    assert wrong_iss.status_code == 401 and 'error="invalid_token"' in wrong_iss.headers["www-authenticate"]
    assert scoped.status_code == 403 and 'error="insufficient_scope"' in scoped.headers["www-authenticate"]
    assert query.status_code == 401
    assert not upstream.called


@pytest.mark.asyncio
async def test_valid_audience_issuer_and_base_scope_reach_local_mcp_discovery(build):
    app, _, upstream, priv = build(cfg_overrides=oauth_overrides())
    token = make_token(priv, aud=RESOURCE, iss=ISSUER, scopes=BASE_SCOPE)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://gateway.test") as client:
        response = await client.post("/mcp", json=modern_discovery(), headers=mcp_headers(token))
    assert response.status_code == 200
    assert response.json()["result"]["capabilities"] == {"tools": {"listChanged": False}}
    assert not upstream.called


@pytest.mark.asyncio
async def test_tool_scope_challenge_blocks_before_upstream(build):
    app, _, upstream, priv = build(
        roles={"agent-1": ["calculate_math"]}, cfg_overrides=oauth_overrides())
    token = make_token(priv, aud=RESOURCE, iss=ISSUER, scopes=BASE_SCOPE)
    request = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "calculate_math", "arguments": {"a": 2, "b": 3}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://gateway.test") as client:
        response = await client.post("/mcp", json=request, headers=mcp_headers(token))
    assert response.status_code == 403
    challenge = response.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in challenge
    scope = challenge.split('scope="', 1)[1].split('"', 1)[0]
    assert set(scope.split()) == {BASE_SCOPE, WRITE_SCOPE}
    assert response.json()["detail"] == "insufficient OAuth scope"
    assert not upstream.called


@pytest.mark.asyncio
async def test_tool_scope_is_not_disclosed_to_rbac_unauthorized_identity(build):
    app, _, upstream, priv = build(roles={"agent-1": []}, cfg_overrides=oauth_overrides())
    token = make_token(priv, aud=RESOURCE, iss=ISSUER, scopes=BASE_SCOPE)
    request = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "calculate_math", "arguments": {"a": 2, "b": 3}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="https://gateway.test") as client:
        response = await client.post("/mcp", json=request, headers=mcp_headers(token))
    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32003
    assert "www-authenticate" not in response.headers
    assert WRITE_SCOPE not in response.text
    assert not upstream.called


@pytest.mark.asyncio
async def test_incident_off_mode_cannot_bypass_oauth_tool_scope(build):
    app, _, upstream, priv = build(cfg_overrides=oauth_overrides(enforcement_mode="off"))
    token = make_token(priv, aud=RESOURCE, iss=ISSUER, scopes=BASE_SCOPE)
    request = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "calculate_math", "arguments": {"a": 2, "b": 3}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="https://gateway.test") as client:
        response = await client.post("/mcp", json=request, headers=mcp_headers(token))
    assert response.status_code == 403
    assert 'error="insufficient_scope"' in response.headers["www-authenticate"]
    assert not upstream.called


@pytest.mark.asyncio
async def test_step_up_token_with_scope_union_reaches_upstream_without_token_passthrough(build):
    captured = []

    async def handler(request):
        captured.append(request)
        message = json.loads(request.content)
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": message["id"],
            "result": {"content": [{"type": "text", "text": "5"}], "isError": False},
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream:
        app, _, _, priv = build(
            roles={"agent-1": ["calculate_math"]}, upstream=upstream,
            cfg_overrides=oauth_overrides(),
        )
        token = make_token(priv, aud=RESOURCE, iss=ISSUER,
                           scopes=f"{BASE_SCOPE} {WRITE_SCOPE}")
        request = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "calculate_math", "arguments": {"a": 2, "b": 3}, "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            }}}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="https://gateway.test") as client:
            response = await client.post("/mcp", json=request, headers=mcp_headers(token))
    assert response.status_code == 200
    assert response.json()["result"]["content"][0]["text"] == "5"
    assert len(captured) == 1
    assert "authorization" not in captured[0].headers


@pytest.mark.parametrize("changes", [
    {"OAUTH_RESOURCE_URI": "http://gateway.test/mcp"},
    {"GATEWAY_JWT_AUDIENCE": "https://other.test/mcp"},
    {"GATEWAY_JWT_ISSUER": "https://other-issuer.test"},
    {"OAUTH_BASE_SCOPES": "unknown"},
    {"OAUTH_TOOL_SCOPES_JSON": '{"calculate_math":["unknown"]}'},
    {"OAUTH_TOOL_SCOPES_JSON": "[]"},
    {"OAUTH_AUTHORIZATION_SERVERS": ISSUER + ",https://backup-auth.test"},
])
def test_invalid_oauth_configuration_fails_startup(monkeypatch, tmp_path, changes):
    env = {
        "OAUTH_PROTECTED_RESOURCE_ENABLED": "true",
        "OAUTH_RESOURCE_URI": RESOURCE,
        "OAUTH_AUTHORIZATION_SERVERS": ISSUER,
        "OAUTH_SCOPES_SUPPORTED": f"{BASE_SCOPE} {WRITE_SCOPE}",
        "OAUTH_BASE_SCOPES": BASE_SCOPE,
        "OAUTH_TOOL_SCOPES_JSON": json.dumps({"calculate_math": [WRITE_SCOPE]}),
        "GATEWAY_JWT_AUDIENCE": RESOURCE,
        "GATEWAY_JWT_ISSUER": ISSUER,
    }
    env.update(changes)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(ValueError):
        load_policy(str(tmp_path / "missing-config.yaml"))


def test_jwks_verification_uses_pinned_url_and_exact_audience(monkeypatch, cfg, rsa_keys):
    private_key, public_key = rsa_keys
    calls = []

    class FakeJwkClient:
        def __init__(self, url, cache_keys, lifespan, timeout):
            calls.append((url, cache_keys, lifespan, timeout))

        def get_signing_key_from_jwt(self, token):
            calls.append(token)
            return type("Key", (), {"key": public_key})()

    monkeypatch.setattr(jwt, "PyJWKClient", FakeJwkClient)
    cfg.jwt_public_key = None
    cfg.jwt_jwks_url = ISSUER + "/.well-known/jwks.json"
    cfg.jwt_issuer = ISSUER
    cfg.jwt_audience = RESOURCE
    verifier = JwtVerifier(cfg)
    token = make_token(private_key, aud=RESOURCE, iss=ISSUER, scopes=BASE_SCOPE)
    assert verifier.verify(token).agent_id == "agent-1"
    assert calls[0] == (ISSUER + "/.well-known/jwks.json", False, cfg.jwt_jwks_ttl, 5)
    assert calls[1] == token


@pytest.mark.parametrize("url", [
    "http://auth.test/jwks", "https://user:pass@auth.test/jwks",
    "https://auth.test/jwks?tenant=other", "https://auth.test/jwks#keys",
])
def test_unsafe_jwks_url_fails_verifier_startup(cfg, url):
    cfg.jwt_public_key = None
    cfg.jwt_jwks_url = url
    with pytest.raises(RuntimeError, match="JWKS_URL"):
        JwtVerifier(cfg)


@pytest.mark.parametrize("ttl", [0, -1, float("nan"), float("inf")])
def test_invalid_jwks_cache_lifetime_fails_verifier_startup(cfg, ttl):
    cfg.jwt_public_key = None
    cfg.jwt_jwks_url = ISSUER + "/jwks"
    cfg.jwt_jwks_ttl = ttl
    with pytest.raises(RuntimeError, match="JWKS_TTL"):
        JwtVerifier(cfg)


def test_jwks_cannot_bypass_production_algorithm_policy(cfg):
    cfg.jwt_public_key = None
    cfg.jwt_jwks_url = ISSUER + "/jwks"
    cfg.jwt_alg = "HS256"
    with pytest.raises(RuntimeError, match="RS256 or ES256"):
        JwtVerifier(cfg)


class MemoryTokenStorage:
    def __init__(self):
        self.tokens = None
        self.client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, client_info):
        self.client = client_info


class HostRouter:
    def __init__(self, gateway, authorization_server):
        self.gateway = gateway
        self.authorization_server = authorization_server

    async def __call__(self, scope, receive, send):
        host = dict(scope.get("headers", [])).get(b"host", b"").decode().split(":", 1)[0]
        app = self.gateway if host == "gateway.test" else self.authorization_server
        await app(scope, receive, send)


@pytest.mark.asyncio
async def test_official_sdk_oauth_discovery_pkce_resource_and_exact_redirect(build, rsa_keys):
    private_key, _ = rsa_keys
    authorization_server = FastAPI()
    flows = {"authorization": [], "token": [], "registration": [], "codes": {}}

    @authorization_server.get("/.well-known/oauth-authorization-server")
    async def authorization_metadata():
        return {
            "issuer": ISSUER,
            "authorization_endpoint": ISSUER + "/authorize",
            "token_endpoint": ISSUER + "/token",
            "registration_endpoint": ISSUER + "/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": [BASE_SCOPE],
        }

    @authorization_server.post("/register")
    async def register(request: Request):
        payload = await request.json()
        flows["registration"].append(payload)
        if payload.get("redirect_uris") != ["https://client.test/callback"]:
            return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
        return {**payload, "client_id": "phase6-client", "client_id_issued_at": int(time.time()),
                "token_endpoint_auth_method": "none"}

    @authorization_server.get("/authorize")
    async def authorize(request: Request):
        params = dict(request.query_params)
        flows["authorization"].append(params)
        if (params.get("redirect_uri") != "https://client.test/callback"
                or params.get("resource") != RESOURCE
                or params.get("code_challenge_method") != "S256"
                or not params.get("code_challenge")):
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        code = f"one-time-code-{len(flows['authorization'])}"
        flows["codes"][code] = {
            "challenge": params["code_challenge"], "scope": params.get("scope", ""),
        }
        callback = params["redirect_uri"] + "?" + urlencode({
            "code": code, "state": params["state"], "iss": ISSUER,
        })
        return RedirectResponse(callback, status_code=302)

    @authorization_server.post("/token")
    async def token(request: Request):
        form = dict(await request.form())
        flows["token"].append(form)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(form.get("code_verifier", "").encode()).digest()
        ).decode().rstrip("=")
        grant = flows["codes"].pop(form.get("code", ""), None)
        if (not grant or grant["challenge"] != challenge
                or form.get("redirect_uri") != "https://client.test/callback"
                or form.get("resource") != RESOURCE):
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        now = int(time.time())
        access_token = jwt.encode({
            "sub": "agent-1", "scope": grant["scope"], "sid": "oauth-session",
            "jti": "oauth-jti", "iat": now, "exp": now + 300,
            "aud": RESOURCE, "iss": ISSUER,
        }, private_key, algorithm="RS256")
        return {"access_token": access_token, "token_type": "Bearer", "expires_in": 300,
                "scope": grant["scope"]}

    upstream_requests = []
    tool = {
        "name": "calculate_math", "description": "Add two integers.",
        "inputSchema": {"type": "object", "properties": {
            "a": {"type": "integer"}, "b": {"type": "integer"}},
            "required": ["a", "b"], "additionalProperties": False},
    }

    async def upstream_handler(request):
        upstream_requests.append(request)
        message = json.loads(request.content)
        method = message["method"]
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "initialize":
            result = {"protocolVersion": LEGACY_VERSION,
                      "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "phase6-upstream", "version": "1"}}
        elif method == "tools/list":
            result = {"tools": [tool]}
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": "5"}], "isError": False}
        else:
            result = {}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler)) as upstream:
        gateway, _, _, _ = build(
            roles={"agent-1": ["calculate_math"]}, upstream=upstream,
            schema_locks={"calculate_math": compute_hash(tool)},
            cfg_overrides=oauth_overrides(),
        )
        routed = HostRouter(gateway, authorization_server)
        callback = []

        async def redirect_handler(url):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=routed), follow_redirects=False) as browser:
                response = await browser.get(url)
            assert response.status_code == 302
            values = parse_qs(urlsplit(response.headers["location"]).query)
            assert values["iss"] == [ISSUER]
            callback.append((values["code"][0], values["state"][0]))

        async def callback_handler():
            return callback.pop()

        provider = OAuthClientProvider(
            RESOURCE,
            OAuthClientMetadata(
                redirect_uris=["https://client.test/callback"],
                token_endpoint_auth_method="none",
                grant_types=["authorization_code"],
                response_types=["code"],
                client_name="EvilGum Phase 6",
            ),
            MemoryTokenStorage(), redirect_handler, callback_handler, timeout=10,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=routed), auth=provider, timeout=10,
        ) as client:
            async with streamable_http_client(RESOURCE, http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    initialized = await session.initialize()
                    listing = await session.list_tools()
                    calculation = await session.call_tool("calculate_math", {"a": 2, "b": 3})

    assert initialized.protocolVersion == LEGACY_VERSION
    assert [item.name for item in listing.tools] == ["calculate_math"]
    assert calculation.content[0].text == "5"
    assert len(flows["registration"]) == 1
    assert len(flows["authorization"]) == 2
    assert len(flows["token"]) == 2
    assert flows["authorization"][0]["resource"] == RESOURCE
    assert flows["authorization"][0]["code_challenge_method"] == "S256"
    assert set(flows["authorization"][1]["scope"].split()) == {BASE_SCOPE, WRITE_SCOPE}
    assert flows["token"][0]["resource"] == RESOURCE
    assert flows["token"][0]["code_verifier"]
    assert not flows["codes"]
    assert upstream_requests
    assert all("authorization" not in request.headers for request in upstream_requests)
    assert sum(json.loads(request.content).get("method") == "tools/call"
               for request in upstream_requests) == 1
