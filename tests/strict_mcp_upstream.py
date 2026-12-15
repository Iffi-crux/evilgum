"""A synthetic MCP upstream that enforces the 2026-07-28 header contract.

It speaks whichever version the gateway sends. For 2026-07-28 requests it
rejects, exactly as a strict server must (HTTP 400, JSON-RPC -32020), any
missing or mismatched Mcp-Method, Mcp-Name or Mcp-Param-* header. It can answer
with JSON or with one finite SSE message, attaches configurable cache hints,
records every request and can set a cookie on every response.
"""
import json

import httpx

from interceptor.mcp_transport import LEGACY_VERSION, MODERN_VERSION
from tests.mcp_headers import NAME_SOURCE, decode, header_text


def tool(name, properties=None, description="Synthetic tool"):
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties or {}}}


def _mapped(schema, path=()):
    """(path, header name) for every x-mcp-header on a properties chain."""
    found = []
    for key, sub in (schema.get("properties") or {}).items():
        if isinstance(sub, dict):
            if "x-mcp-header" in sub:
                found.append((path + (key,), sub["x-mcp-header"]))
            found.extend(_mapped(sub, path + (key,)))
    return found


class StrictUpstream:
    def __init__(self, *, tools=(), resources=(), templates=(), prompts=(), sse=False,
                 cache_scope="public", ttl_ms=60000, set_cookie=None, require_bearer=None):
        self.tools = list(tools)
        self.resources = list(resources)
        self.templates = list(templates)
        self.prompts = list(prompts)
        self.sse = sse
        self.cache_scope, self.ttl_ms = cache_scope, ttl_ms
        self.set_cookie = set_cookie          # callable(message) -> cookie value, or None
        self.require_bearer = require_bearer  # exact Authorization value, or None
        self.requests = []                    # (lower-cased headers dict, message)
        self.header_errors = []

    def headers_of(self, method):
        return [h for h, m in self.requests if m.get("method") == method]

    def _check_modern_headers(self, request, message):
        def single(name):
            values = request.headers.get_list(name)
            return values[0] if len(values) == 1 else None
        method = message.get("method")
        if single("mcp-method") != method:
            return "Mcp-Method"
        key = NAME_SOURCE.get(method)
        if key is not None:
            raw = single("mcp-name")
            try:
                if raw is None or decode(raw) != message["params"][key]:
                    return "Mcp-Name"
            except ValueError:
                return "Mcp-Name"
        if method == "tools/call":
            definition = next((t for t in self.tools if t["name"] == message["params"]["name"]), None)
            for path, header in _mapped(definition["inputSchema"]) if definition else []:
                value = message["params"].get("arguments", {})
                for part in path:
                    value = value.get(part) if isinstance(value, dict) else None
                raw = single("mcp-param-" + header.lower())
                if value is None:
                    if request.headers.get_list("mcp-param-" + header.lower()):
                        return "Mcp-Param-" + header
                    continue
                try:
                    if raw is None or decode(raw) != header_text(value):
                        return "Mcp-Param-" + header
                except ValueError:
                    return "Mcp-Param-" + header
        return None

    def _result(self, message, modern):
        method, params = message["method"], message.get("params", {})
        if method == "initialize":
            return {"protocolVersion": LEGACY_VERSION, "serverInfo": {"name": "strict", "version": "1"},
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}}}
        if method == "ping":
            return {}
        if method == "tools/list":
            result = {"tools": self.tools}
        elif method == "resources/list":
            result = {"resources": self.resources}
        elif method == "resources/templates/list":
            result = {"resourceTemplates": self.templates}
        elif method == "prompts/list":
            result = {"prompts": self.prompts}
        elif method == "resources/read":
            result = {"contents": [{"uri": params["uri"], "mimeType": "text/plain", "text": "synthetic contents"}]}
        elif method == "prompts/get":
            result = {"messages": [{"role": "user", "content": {"type": "text", "text": "synthetic prompt"}}]}
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": "called " + params["name"]}]}
        else:
            return None
        if modern:
            result["resultType"] = "complete"
            if method.endswith("/list") or method == "resources/read":
                result.update(cacheScope=self.cache_scope, ttlMs=self.ttl_ms)
        return result

    def transport(self):
        async def handler(request):
            message = json.loads(request.content)
            self.requests.append(({k.lower(): v for k, v in request.headers.items()}, message))
            if self.require_bearer is not None and request.headers.get("authorization") != self.require_bearer:
                return httpx.Response(401)
            extra = {}
            if self.set_cookie is not None:
                extra["set-cookie"] = self.set_cookie(message) + "; Path=/"
            if "id" not in message:
                return httpx.Response(202, headers=extra)
            modern = request.headers.get("mcp-protocol-version") == MODERN_VERSION
            if modern:
                bad = self._check_modern_headers(request, message)
                if bad is not None:
                    self.header_errors.append(bad)
                    return httpx.Response(400, headers=extra, json={"jsonrpc": "2.0", "id": message["id"],
                        "error": {"code": -32020, "message": "Header mismatch: " + bad}})
            result = self._result(message, modern)
            payload = ({"jsonrpc": "2.0", "id": message["id"], "result": result} if result is not None else
                       {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "no"}})
            if self.sse:
                body = "event: message\ndata: " + json.dumps(payload) + "\n\n"
                return httpx.Response(200, headers={**extra, "content-type": "text/event-stream"},
                                      content=body.encode())
            return httpx.Response(200, headers=extra, json=payload)
        return httpx.MockTransport(handler)
