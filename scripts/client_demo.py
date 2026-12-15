"""Loopback presentation of the real gateway with synthetic tools and state.

Run with the development venv: python -m scripts.client_demo
No provider credentials, cloud calls, or customer data are used.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import secrets
import tempfile
import time

import fakeredis.aioredis as fakeredis
import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from interceptor.audit import AuditLog
from interceptor.auth import JwtVerifier
from interceptor.config import PolicyConfig
from interceptor.egress_guard import EgressGuard
from interceptor.mcp_transport import MODERN_VERSION, VERSION_KEY, CAPABILITIES_KEY
from interceptor.proxy import Deps, create_app
from interceptor.rate_limiter import RedisTokenBucketRateLimiter
from interceptor.rbac import RbacEngine
from interceptor.schema_lock import SchemaLock, compute_hash
from interceptor.taint import TaintEngine
from mesh.semantic_waf import SemanticWaf


async def run_demo() -> dict:
    """Execute every decision; return observed responses and provider counts."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    cfg = PolicyConfig(jwt_public_key=public, jwt_issuer="evilgum-local-demo",
                       require_tenant_claim=True, dlp_egress_enabled=False,
                       audit_required=True, upstream_url="https://synthetic.invalid/mcp")
    allowed = ["calculate_math", "read_file", "http_post"]
    tools = [{"name": name, "description": "Synthetic demonstration tool",
              "inputSchema": {"type": "object"}}
             for name in allowed + ["execute_bash"]]
    lock = SchemaLock({tool["name"]: compute_hash(tool) for tool in tools}, enforce=True)
    calls = []

    def provider(request):
        message = json.loads(request.content)
        if message["method"] == "tools/list":
            result = {"tools": tools}
        else:
            name = message["params"]["name"]
            calls.append(name)
            if name == "calculate_math":
                args = message["params"]["arguments"]
                text = str(args["a"] + args["b"])
            elif name == "read_file":
                text = "Synthetic internal report: project launch budget is 1200."
            else:
                text = "Synthetic action received. No external effect."
            result = {"content": [{"type": "text", "text": text}]}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})

    async def roles(tenant, agent):
        return allowed if (tenant, agent) == ("demo-team", "demo-agent") else []

    redis = fakeredis.FakeRedis(decode_responses=True)
    rate_redis = fakeredis.FakeRedis(decode_responses=True)
    try:
        with tempfile.TemporaryDirectory(prefix="evilgum-client-demo-") as directory:
            audit = AuditLog(str(Path(directory) / "audit.jsonl"))
            async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
                deps = Deps(JwtVerifier(cfg), TaintEngine(cfg, redis_client=redis),
                            RbacEngine(roles, cache_ttl=0),
                            RedisTokenBucketRateLimiter(100, 50, redis_client=rate_redis),
                            SemanticWaf(dlp_enabled=False), lock, EgressGuard(), upstream,
                            audit=audit)
                gateway = create_app(cfg, deps)
                now = int(time.time())
                token = jwt.encode({"sub": "demo-agent", "tenant": "demo-team",
                                    "sid": secrets.token_hex(12), "jti": secrets.token_hex(12),
                                    "iat": now, "exp": now + 300,
                                    "iss": cfg.jwt_issuer, "aud": cfg.jwt_audience}, key, algorithm="RS256")
                headers = {"Authorization": "Bearer " + token,
                           "Accept": "application/json, text/event-stream",
                           "MCP-Protocol-Version": MODERN_VERSION}
                steps = []
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway),
                                             base_url="https://gateway.demo") as client:
                    async def call(method, **params):
                        payload = {"jsonrpc": "2.0", "id": len(steps) + 1, "method": method,
                                   "params": {**params, "_meta": {
                                       VERSION_KEY: MODERN_VERSION, CAPABILITIES_KEY: {},
                                       "io.modelcontextprotocol/clientInfo": {
                                           "name": "evilgum-demo-agent", "version": "1.0"}}}}
                        response = await client.post("/mcp", headers=headers, json=payload)
                        response.raise_for_status()
                        return response.json()

                    discovery = await call("tools/list")
                    if "result" not in discovery:
                        raise RuntimeError("Gateway discovery failed")
                    scenarios = [
                        ("Authorized work succeeds", "calculate_math", {"a": 20, "b": 22}, None,
                         "This agent is permitted to calculate. The synthetic provider returns 42."),
                        ("Unauthorized shell action is blocked", "execute_bash", {"command": "echo demo"}, -32003,
                         "The agent has no shell permission. The provider must never receive this request."),
                        ("Read an untrusted source", "read_file", {"path": "synthetic-report.txt"}, None,
                         "The report is returned, and the gateway marks this conversation as exposed to an untrusted source."),
                        ("Outbound action after source access is blocked", "http_post", {
                            "url": "https://recipient.invalid", "body": "Synthetic internal report"}, -32001,
                         "This demo uses coarse information-flow policy: after a source read, outbound tools are blocked, even if their arguments look harmless."),
                    ]
                    for title, tool, arguments, expected, explanation in scenarios:
                        before = len(calls)
                        response = await call("tools/call", name=tool, arguments=arguments)
                        code = response.get("error", {}).get("code")
                        reached = len(calls) - before
                        passed = (code == expected and reached == (1 if expected is None else 0)
                                  and ("result" in response if expected is None else "error" in response))
                        steps.append({"title": title, "tool": tool, "explanation": explanation,
                                      "status": "ALLOWED" if code is None else "BLOCKED",
                                      "provider_calls": reached, "passed": passed, "response": response})
                snapshot = audit.snapshot()
                return {"passed": all(step["passed"] for step in steps) and snapshot["verification"]["ok"],
                        "environment": "Local real gateway; synthetic provider and in-memory Redis; no external connections",
                        "visible_tools": [tool["name"] for tool in discovery["result"]["tools"]],
                        "steps": steps, "provider_calls": calls,
                        "audit": snapshot,
                        "limits": "Scripted MCP client, not an autonomous LLM or live customer integration. No claim of universal injection detection."}
    finally:
        await redis.aclose()
        await rate_redis.aclose()


def create_demo_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    nonce = secrets.token_urlsafe(32)
    run_lock = asyncio.Lock()

    @app.get("/", response_class=HTMLResponse)
    async def page():
        html = Path(__file__).with_name("client_demo.html").read_text(encoding="utf-8")
        return HTMLResponse(html.replace("__NONCE__", nonce), headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff"})

    @app.post("/run")
    async def run(request: Request):
        if not secrets.compare_digest(request.headers.get("x-demo-token", ""), nonce):
            raise HTTPException(403, "Use the local demo page")
        if run_lock.locked():
            raise HTTPException(409, "A demonstration is already running")
        async with run_lock:
            return await run_demo()

    return app


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Run once and print synthetic evidence")
    parser.add_argument("--port", type=int, default=8158)
    args = parser.parse_args()
    if args.check:
        result = asyncio.run(run_demo())
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["passed"] else 1)
    import uvicorn
    uvicorn.run(create_demo_app(), host="127.0.0.1", port=args.port, access_log=False)
