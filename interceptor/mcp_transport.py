"""Bounded MCP compatibility profile: tools, approved resources and prompts.

This module does not forward caller credentials, sessions, or arbitrary headers.
It accepts legacy 2025-11-25 and stateless 2026-07-28 clients, and can bridge
either one to a configured upstream version. Finite SSE responses are decoded
before the normal security checks; stateful upstreams remain unsupported.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import copy
import http.cookiejar
import json
import logging
import re

from fastapi import HTTPException, Request

LEGACY_VERSION = "2025-11-25"
MODERN_VERSION = "2026-07-28"
PROTOCOL_VERSION = LEGACY_VERSION  # compatibility alias for existing callers
SUPPORTED_VERSIONS = (MODERN_VERSION, LEGACY_VERSION)
# Read-only resource and prompt requests are mediated like tools. Subscriptions,
# sampling, elicitation, roots and every other server-initiated request remain
# outside the profile.
RESOURCE_PROMPT_METHODS = {"resources/list", "resources/templates/list", "resources/read",
                           "prompts/list", "prompts/get"}
LEGACY_METHODS = {"initialize", "ping", "tools/list", "tools/call"} | RESOURCE_PROMPT_METHODS
MODERN_METHODS = {"server/discover", "ping", "tools/list", "tools/call"} | RESOURCE_PROMPT_METHODS
# Listing method -> (result key, identity field of each item, noun for errors).
LIST_METHODS = {
    "tools/list": ("tools", "name", "tool"),
    "resources/list": ("resources", "uri", "resource"),
    "resources/templates/list": ("resourceTemplates", "uriTemplate", "resource template"),
    "prompts/list": ("prompts", "name", "prompt"),
}
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
# A paginated upstream tools/list is followed by the gateway itself, so clients
# always receive one complete listing and never an upstream cursor.
MAX_LIST_PAGES = 10
MAX_LIST_TOOLS = 100
MAX_LIST_ITEMS = MAX_LIST_TOOLS  # the same bound for every merged listing
MAX_CURSOR_CHARS = 1024
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"


# 2026-07-28 standard request headers. Mcp-Method is required on every
# request; Mcp-Name carries params.name (tools/call, prompts/get) or
# params.uri (resources/read). Schema-defined headers (x-mcp-header) are
# sent as Mcp-Param-{Name}. Mismatches are HTTP 400 with HeaderMismatch.
HEADER_MISMATCH = -32020
NAME_SOURCES = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
PARAM_PREFIX = "mcp-param-"
MAX_ROUTING_HEADER_CHARS = 8192
MAX_PARAMETER_HEADERS = 32
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_SAFE_INTEGER = 2 ** 53 - 1
# Cacheable results (CacheableResult). EvilGum filters, inspects or rewrites
# each one per principal, so a modern client always receives them as
# private and immediately stale, whatever the upstream hinted.
CACHEABLE_METHODS = frozenset(LIST_METHODS) | {"resources/read"}
MODERN_ONLY_RESULT_FIELDS = ("resultType", "cacheScope", "ttlMs")


class HeaderMismatch(ValueError):
    """A standard or schema-defined header is missing, malformed or disagrees
    with the request body. The header value is never echoed."""

    def __init__(self, header):
        self.header = header
        super().__init__(f"Header mismatch: {header}")


def header_mismatch_error(message, error):
    return {"jsonrpc": "2.0", "id": message.get("id") if isinstance(message, dict) else None,
            "error": {"code": HEADER_MISMATCH,
                      "message": f"Header mismatch: {error.header} is missing or does not match the request body"}}


class RejectCookies(http.cookiejar.DefaultCookiePolicy):
    """Never store or send an upstream cookie (EG-06). A gateway client is
    shared by every principal, so a cookie would create continuity between
    callers; no supported upstream contract is identity-isolated by cookie."""

    def set_ok(self, cookie, request):
        return False

    def return_ok(self, cookie, request):
        return False


def reject_cookies(client):
    """Make a shared HTTPX client cookie-free (idempotent)."""
    cookies = getattr(client, "cookies", None)
    jar = getattr(cookies, "jar", None)
    if not isinstance(jar, http.cookiejar.CookieJar):
        return
    if not isinstance(getattr(jar, "_policy", None), RejectCookies):
        jar.set_policy(RejectCookies())
    if len(jar):
        jar.clear()


def _plain_header_text(text):
    return (all(c == "\t" or 0x20 <= ord(c) <= 0x7E for c in text)
            and text == text.strip(" \t")
            and not (text.startswith("=?base64?") and text.endswith("?=")))


def header_text(value):
    """String form of a header-mapped value: bool, safe integer or string."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if not -_SAFE_INTEGER <= value <= _SAFE_INTEGER:
            raise ValueError("Header-mapped integer outside the safe range")
        return str(value)
    if isinstance(value, float) and value.is_integer() and abs(value) <= _SAFE_INTEGER:
        return str(int(value))
    if isinstance(value, str):
        return value
    raise ValueError("Header-mapped values must be strings, integers or booleans")


def encode_header_value(value) -> str:
    """Encode for an MCP header: plain visible ASCII as-is, anything else as
    ``=?base64?<base64 of UTF-8>?=``."""
    text = header_text(value)
    if _plain_header_text(text):
        return text
    return "=?base64?" + base64.b64encode(text.encode("utf-8")).decode("ascii") + "?="


def decode_header_value(raw: str) -> str:
    """Decode a received MCP header value; ValueError if malformed."""
    if (not isinstance(raw, str) or len(raw) > MAX_ROUTING_HEADER_CHARS
            or not all(c == "\t" or 0x20 <= ord(c) <= 0x7E for c in raw)):
        raise ValueError("Invalid header characters")
    if raw.startswith("=?base64?") and raw.endswith("?=") and len(raw) >= 11:
        try:
            return base64.b64decode(raw[9:-2], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            raise ValueError("Invalid Base64 header value") from None
    return raw


def parameter_headers(input_schema):
    """x-mcp-header mappings of a tool input schema: ((path, header), ...).

    Raises ValueError for any mapping the 2026-07-28 rules forbid: a name that
    is empty, not an HTTP token or not unique ignoring case; a mapping on a
    type other than string, integer or boolean; or a mapping that is not
    reachable through ``properties`` alone (arrays, combinators, conditionals
    and references are refused). A tool with such a mapping is unavailable
    wherever 2026-07-28 headers are used.
    """
    data_keywords = {"enum", "const", "default", "examples"}
    found, names = [], set()

    def visit(node, path, static):
        if isinstance(node, list):
            for child in node:
                visit(child, path, False)
            return
        if not isinstance(node, dict):
            return
        if "x-mcp-header" in node:
            header = node["x-mcp-header"]
            if not static or not path:
                raise ValueError("x-mcp-header is only allowed on statically reachable properties")
            if not isinstance(header, str) or not _TOKEN.fullmatch(header):
                raise ValueError("x-mcp-header must be an HTTP token")
            if header.lower() in names:
                raise ValueError("x-mcp-header names must be unique")
            if node.get("type") not in ("string", "integer", "boolean"):
                raise ValueError("x-mcp-header applies only to string, integer or boolean properties")
            names.add(header.lower())
            found.append((tuple(path), header))
        for key, child in node.items():
            if key in data_keywords or key == "x-mcp-header":
                continue
            if key == "properties" and isinstance(child, dict):
                for name, sub in child.items():
                    visit(sub, path + [name], static)
            elif key.startswith("x-"):
                continue  # other vendor annotations are opaque data
            else:
                visit(child, path, False)

    if input_schema is not None and not isinstance(input_schema, dict):
        raise ValueError("Invalid input schema")
    visit(input_schema or {}, [], True)
    if len(found) > MAX_PARAMETER_HEADERS:
        raise ValueError("Too many x-mcp-header mappings")
    return tuple(found)


def _mapped_value(arguments, path):
    value = arguments
    for part in path:
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def routing_headers(message, mappings=()):
    """Standard headers derived from one validated outgoing message."""
    method = message["method"]
    headers = {"Mcp-Method": method}
    source = NAME_SOURCES.get(method)
    params = message.get("params") or {}
    if source is not None:
        headers["Mcp-Name"] = encode_header_value(params[source])
    if method == "tools/call":
        arguments = params.get("arguments") or {}
        for path, header in mappings or ():
            value = _mapped_value(arguments, path)
            if value is not None:
                headers["Mcp-Param-" + header] = encode_header_value(value)
    return headers


def _single_header(request, name):
    values = request.headers.getlist(name)
    if len(values) > 1:
        raise HeaderMismatch(name)
    return values[0] if values else None


def _matches(raw, expected) -> bool:
    try:
        received = decode_header_value(raw)
    except ValueError:
        return False
    if isinstance(expected, bool) or isinstance(expected, str):
        return received == header_text(expected)
    if isinstance(expected, (int, float)):
        try:
            number = float(received) if any(c in received for c in ".eE") else int(received, 10)
        except ValueError:
            return False
        return number == expected
    return False


def check_routing_headers(request, message, required: bool) -> None:
    """Ingress consistency of Mcp-Method and Mcp-Name with the body.

    Required for 2026-07-28 requests; for older versions they are optional
    but, when present, must still agree with the body.
    """
    method = message.get("method")
    sent_method = _single_header(request, "mcp-method")
    if sent_method is None:
        if required:
            raise HeaderMismatch("Mcp-Method")
    elif not _matches(sent_method, method):
        raise HeaderMismatch("Mcp-Method")
    source = NAME_SOURCES.get(method)
    sent_name = _single_header(request, "mcp-name")
    if source is None:
        if sent_name is not None:
            raise HeaderMismatch("Mcp-Name")
        return
    if sent_name is None:
        if required:
            raise HeaderMismatch("Mcp-Name")
        return
    if not _matches(sent_name, (message.get("params") or {}).get(source)):
        raise HeaderMismatch("Mcp-Name")


def check_parameter_headers(request, message, mappings) -> None:
    """Ingress consistency of Mcp-Param-* with a tools/call body.

    A mapped value present in the body requires a matching header; a header
    for a mapped value absent from the body is a mismatch. Unrecognized
    Mcp-Param headers are ignored and never forwarded: outbound headers are
    always derived again from the validated body.
    """
    arguments = (message.get("params") or {}).get("arguments") or {}
    for path, header in mappings or ():
        sent = _single_header(request, PARAM_PREFIX + header.lower())
        value = _mapped_value(arguments, path)
        if value is None:
            if sent is not None:
                raise HeaderMismatch("Mcp-Param-" + header)
            continue
        if sent is None or not _matches(sent, value):
            raise HeaderMismatch("Mcp-Param-" + header)


def finalize_result(payload, method, client_version):
    """Last step before a result leaves the gateway (after every transform).

    Modern cacheable results are private and immediately stale: each one was
    filtered or inspected for this principal. Legacy clients never receive
    modern-only result fields.
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
        return payload
    result = payload["result"]
    if client_version == MODERN_VERSION:
        if method in CACHEABLE_METHODS:
            result.update(cacheScope="private", ttlMs=0)
    elif client_version == LEGACY_VERSION:
        for key in MODERN_ONLY_RESULT_FIELDS:
            result.pop(key, None)
    return payload


class UnsupportedProtocolVersion(ValueError):
    def __init__(self, requested):
        self.requested = requested if isinstance(requested, str) else ""
        super().__init__("unsupported MCP protocol version")


def unsupported_version_error(message, error):
    return {"jsonrpc": "2.0", "id": message.get("id") if isinstance(message, dict) else None,
            "error": {"code": -32022, "message": "Unsupported protocol version",
                      "data": {"supported": list(SUPPORTED_VERSIONS), "requested": error.requested}}}


def validate_headers(request: Request, cfg) -> None:
    origin = request.headers.get("origin")
    if origin is not None and origin not in cfg.mcp_allowed_origins:
        raise HTTPException(403, "Origin is not allowed")
    if "mcp-session-id" in request.headers or "last-event-id" in request.headers:
        raise HTTPException(400, "This endpoint supports stateless requests without resumption only")


def validate_message(request: Request, message) -> str:
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "Content-Type must be application/json")
    accepts = {part.split(";", 1)[0].strip().lower() for part in request.headers.get("accept", "").split(",")}
    if not {"application/json", "text/event-stream"} <= accepts:
        raise HTTPException(406, "Accept must include application/json and text/event-stream")
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise HTTPException(400, "One JSON-RPC 2.0 message is required; batches are unsupported")
    method = message.get("method")
    if not isinstance(method, str):
        raise HTTPException(400, "Server-initiated requests and client responses are unsupported")
    params = message.get("params", {})
    if not isinstance(params, dict):
        raise HTTPException(400, "params must be an object")
    header_version = request.headers.get("mcp-protocol-version")
    meta = params.get("_meta") if isinstance(params, dict) else None
    modern_marker = isinstance(meta, dict) and VERSION_KEY in meta
    if method == "initialize":
        version = params.get("protocolVersion")
    elif modern_marker or header_version == MODERN_VERSION or method == "server/discover":
        version = meta.get(VERSION_KEY) if isinstance(meta, dict) else header_version
    else:
        version = header_version
    if version not in SUPPORTED_VERSIONS:
        raise UnsupportedProtocolVersion(version)
    if version == MODERN_VERSION:
        if method not in MODERN_METHODS:
            raise HTTPException(400, "Method is outside the supported modern tools-only profile")
        if "params" not in message or not isinstance(meta, dict):
            raise HTTPException(400, "Modern MCP requests require params._meta")
        if meta.get(VERSION_KEY) != MODERN_VERSION or header_version != MODERN_VERSION:
            raise HTTPException(400, "Modern MCP metadata and protocol header must match")
        if not isinstance(meta.get(CAPABILITIES_KEY), dict):
            raise HTTPException(400, "Modern MCP requests require per-request client capabilities")
        client_info = meta.get("io.modelcontextprotocol/clientInfo")
        if client_info is not None and (not isinstance(client_info, dict)
                or not all(isinstance(client_info.get(k), str) and client_info[k] for k in ("name", "version"))):
            raise HTTPException(400, "Invalid modern MCP client information")
        check_routing_headers(request, message, required=True)
        if "inputResponses" in params or "requestState" in params:
            raise HTTPException(400, "Input-required continuation is outside the supported tools-only profile")
        if type(message.get("id")) not in (str, int):
            raise HTTPException(400, "Modern MCP requests require a string or integer id")
    elif method == "notifications/initialized":
        if "id" in message:
            raise HTTPException(400, "Notifications must not have an id")
    elif method in LEGACY_METHODS:
        if type(message.get("id")) not in (str, int):
            raise HTTPException(400, "Requests require a string or integer id")
    else:
        raise HTTPException(400, "Method is outside the supported tools-only profile")
    if version == LEGACY_VERSION:
        check_routing_headers(request, message, required=False)
    if version == LEGACY_VERSION and method == "initialize":
        if params.get("capabilities", {}) != {}:
            raise HTTPException(400, "Client capabilities are unsupported in this stateless profile")
        if header_version is not None and header_version != LEGACY_VERSION:
            raise HTTPException(400, "Protocol header does not match initialization")
    elif version == LEGACY_VERSION and header_version != LEGACY_VERSION:
        raise HTTPException(400, f"MCP-Protocol-Version must be {LEGACY_VERSION}")
    if method == "tools/call":
        if not isinstance(params.get("name"), str) or not params["name"]:
            raise HTTPException(400, "Tool name is required")
        if not isinstance(params.get("arguments", {}), dict):
            raise HTTPException(400, "Tool arguments must be an object")
        if "task" in params:
            raise HTTPException(400, "Task-augmented calls are unsupported")
    if method == "resources/read":
        if not isinstance(params.get("uri"), str) or not params["uri"]:
            raise HTTPException(400, "Resource URI is required")
        if set(params) - {"uri", "_meta"}:
            raise HTTPException(400, "Unsupported resources/read parameters")
    if method == "prompts/get":
        if not isinstance(params.get("name"), str) or not params["name"]:
            raise HTTPException(400, "Prompt name is required")
        if not isinstance(params.get("arguments", {}), dict):
            raise HTTPException(400, "Prompt arguments must be an object")
        if set(params) - {"name", "arguments", "_meta"}:
            raise HTTPException(400, "Unsupported prompts/get parameters")
    return version


def gateway_capabilities(approved=None, upstream=None):
    """Capabilities EvilGum presents: tools always; resources/prompts only when
    this deployment approved at least one (and, when the upstream's own
    initialize result is known, the upstream also offers them). Subscriptions
    and change notifications are never offered."""
    approved = approved or {}
    capabilities = {"tools": {"listChanged": False}}
    def offered(name):
        return approved.get(name) is True and (upstream is None or (
            isinstance(upstream, dict) and isinstance(upstream.get(name), dict)))
    if offered("resources"):
        capabilities["resources"] = {"subscribe": False, "listChanged": False}
    if offered("prompts"):
        capabilities["prompts"] = {"listChanged": False}
    return capabilities


def discovery_response(message, approved=None):
    return {"jsonrpc": "2.0", "id": message["id"], "result": {
        "supportedVersions": list(SUPPORTED_VERSIONS),
        "capabilities": gateway_capabilities(approved),
        "cacheScope": "private", "ttlMs": 300000, "resultType": "complete",
        "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "evilgum", "version": "0.6"}}}}


def legacy_initialize_response(message, approved=None):
    """Terminate the legacy handshake when the configured upstream is stateless.

    The 2026 protocol has no initialize exchange. EvilGum therefore presents its
    own deliberately limited legacy capabilities and translates subsequent
    tools requests at the trust boundary.
    """
    return {"jsonrpc": "2.0", "id": message["id"], "result": {
        "protocolVersion": LEGACY_VERSION,
        "capabilities": gateway_capabilities(approved),
        "serverInfo": {"name": "evilgum", "version": "0.6"}}}


def _bridge_request(message, client_version, upstream_version):
    outgoing = copy.deepcopy(message)
    params = outgoing.get("params", {})
    if client_version == MODERN_VERSION and upstream_version == LEGACY_VERSION:
        params.pop("_meta", None)
    elif client_version == LEGACY_VERSION and upstream_version == MODERN_VERSION:
        params["_meta"] = {VERSION_KEY: MODERN_VERSION, CAPABILITIES_KEY: {}}
    outgoing["params"] = params
    return outgoing


def _bridge_response(payload, method, client_version, upstream_version):
    if "result" not in payload or client_version == upstream_version:
        return payload
    result = payload["result"]
    if not isinstance(result, dict):
        raise ValueError("Invalid upstream result")
    if client_version == MODERN_VERSION:
        result["resultType"] = "complete"
        result.setdefault("_meta", {"io.modelcontextprotocol/serverInfo": {"name": "evilgum", "version": "0.6"}})
        if method in LIST_METHODS:
            result.update(cacheScope="private", ttlMs=0)
    else:
        for key in ("resultType", "cacheScope", "ttlMs", "_meta"):
            result.pop(key, None)
    return payload


def valid_cursor(value) -> bool:
    """An opaque pagination cursor: 1..1024 printable ASCII characters."""
    return (isinstance(value, str) and 1 <= len(value) <= MAX_CURSOR_CHARS
            and all(32 <= ord(c) <= 126 for c in value))


def _validate_upstream_result(payload, method, version):
    if "result" not in payload:
        return
    result = payload["result"]
    if not isinstance(result, dict):
        raise ValueError("Invalid upstream result")
    if method in LIST_METHODS and result.get("nextCursor") is not None and not valid_cursor(result["nextCursor"]):
        raise ValueError(f"Invalid upstream {method} cursor")
    if method == "resources/read" and not isinstance(result.get("contents"), list):
        raise ValueError("Invalid resources/read result")
    if method == "prompts/get" and not isinstance(result.get("messages"), list):
        raise ValueError("Invalid prompts/get result")
    if version == MODERN_VERSION:
        if result.get("resultType") != "complete":
            raise ValueError("Unsupported modern MCP result type")
        if method in LIST_METHODS and (not isinstance(result.get(LIST_METHODS[method][0]), list)
                or result.get("cacheScope") not in {"private", "public"}
                or type(result.get("ttlMs")) is not int or result["ttlMs"] < 0):
            raise ValueError(f"Invalid modern {method} result")
        if method == "tools/call" and not isinstance(result.get("content"), list):
            raise ValueError("Invalid modern tools/call result")


def _decode_finite_sse(data: bytes):
    """Decode one completed SSE message within the transport's existing limits."""
    text = data.decode('utf-8-sig', errors='strict')
    lines = re.split(r'\r\n|\r|\n', text)
    event_type = ''
    fields = []
    messages = []
    for line in lines[:-1]:
        if not line:
            if fields and '\n'.join(fields):
                if event_type not in ('', 'message'):
                    raise ValueError('Unsupported SSE event type')
                messages.append(json.loads('\n'.join(fields)))
                if len(messages) > 1:
                    raise ValueError('Multiple SSE messages are unsupported')
            fields = []
            event_type = ''
            continue
        if line.startswith(':'):
            continue
        name, separator, value = line.partition(':')
        if separator and value.startswith(' '):
            value = value[1:]
        if name == 'data':
            fields.append(value)
        elif name == 'event':
            event_type = value
    if lines[-1] or fields or len(messages) != 1:
        raise ValueError('Incomplete SSE response')
    return messages[0]


async def forward_json(client, cfg, message, **options):
    """Return a validated RPC response, or None for an accepted notification.

    A total deadline also bounds servers that trickle bytes indefinitely. Limits
    apply to decoded bytes, including compressed responses. A tools/list is
    followed across upstream pages within one deadline and one size budget; so
    are resources/list, resources/templates/list and prompts/list.
    """
    if isinstance(message, dict) and message.get("method") in LIST_METHODS and "id" in message:
        return await asyncio.wait_for(_forward_list(client, cfg, message, **options),
                                      timeout=cfg.mcp_upstream_timeout_seconds)
    return await _forward_once(client, cfg, message, **options)


async def _forward_list(client, cfg, message, **options):
    """Merge a paginated upstream listing; a single page is returned unchanged.

    Bounds: at most MAX_LIST_PAGES pages and MAX_LIST_ITEMS items, all pages
    together within mcp_max_response_bytes, no repeated cursor and no item
    (tool/prompt name, resource URI, template) listed twice. Any violation
    fails closed: a partial listing is never returned, and no upstream cursor
    ever reaches the client.
    """
    key, identity, noun = LIST_METHODS[message["method"]]
    if message.get("params", {}).get("cursor") is not None:
        raise ValueError("Client pagination cursors are unsupported")
    sizes = []
    first = await _forward_once(client, cfg, message, size_out=sizes, **options)
    if not isinstance(first, dict) or "result" not in first:
        return first
    result = first["result"]
    cursor = result.pop("nextCursor", None)
    # Only the first exchange may observe a session or provider receipt.
    later = {**options, "receipt_out": None, "allow_session_creation": False, "session_out": None}
    names, seen, items, pages = set(), set(), [], 1

    def merge(page_result):
        if not isinstance(page_result.get(key), list):
            raise ValueError(f"Invalid paginated {noun} listing")
        for item in page_result[key]:
            name = item.get(identity) if isinstance(item, dict) else None
            if not isinstance(name, str):
                raise ValueError(f"Invalid paginated {noun} definition")
            if name in names:
                raise ValueError(f"Upstream listed a {noun} on more than one page")
            names.add(name)
            items.append(item)
        if len(items) > MAX_LIST_ITEMS:
            raise ValueError(f"Upstream {noun} listing exceeds the {noun} limit")

    # One page or many: the same identity, duplicate and count checks (EG-23).
    merge(result)
    while cursor is not None:
        if cursor in seen:
            raise ValueError(f"Upstream repeated a {message['method']} cursor")
        seen.add(cursor)
        pages += 1
        if pages > MAX_LIST_PAGES:
            raise ValueError(f"Upstream {noun} listing exceeds the page limit")
        page_message = copy.deepcopy(message)
        page_message["params"] = {**message.get("params", {}), "cursor": cursor}
        page = await _forward_once(client, cfg, page_message, size_out=sizes, **later)
        if sum(sizes) > cfg.mcp_max_response_bytes:
            raise ValueError(f"Upstream {noun} listing exceeds limit")
        if not isinstance(page, dict) or "result" not in page:
            raise ValueError(f"Upstream {noun} listing could not be completed")
        cursor = page["result"].get("nextCursor")
        merge(page["result"])
    result[key] = items
    return first


async def _forward_once(client, cfg, message, *, protocol_version=LEGACY_VERSION,
                        gateway_attestation=None, user_assertion=None, receipt_out=None, upstream_session=None,
                        allow_session_creation=False, session_out=None, size_out=None, approved=None,
                        param_headers=()):
    upstream_version = cfg.mcp_upstream_protocol_version
    outgoing = _bridge_request(message, protocol_version, upstream_version)
    # EG-06: the client is shared by every principal; never keep or replay
    # an upstream cookie, whatever the gateway mode.
    reject_cookies(client)
    headers = {"Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": upstream_version}
    if upstream_version == MODERN_VERSION and "id" in outgoing:
        # EG-11: derived from the validated message, never copied from the client.
        if param_headers is None:
            raise ValueError("Tool has an invalid x-mcp-header mapping")
        headers.update(routing_headers(outgoing, param_headers))
    if gateway_attestation is not None:
        headers["X-EvilGum-Attestation"] = gateway_attestation
    if user_assertion is not None:
        # Portal-signed identity of a public server's end user (never the user's own token).
        headers["X-EvilGum-User"] = user_assertion
    if upstream_session is not None:
        headers['MCP-Session-Id'] = upstream_session
    if upstream_session is not None or allow_session_creation:
        # httpx clients retain upstream cookies by default. A shared client must
        # not replay a cookie from one identity into another identity's session.
        headers['Cookie'] = ''

    async def exchange():
        async with client.stream("POST", cfg.upstream_url, json=outgoing, headers=headers, follow_redirects=False) as response:
            if response.status_code == 404 and upstream_session is not None:
                from interceptor.upstream_sessions import UpstreamSessionExpired
                raise UpstreamSessionExpired()
            response.raise_for_status()
            received_session = response.headers.get('mcp-session-id')
            if received_session is not None:
                if (not 1 <= len(received_session) <= 256
                        or not all(33 <= ord(c) <= 126 for c in received_session)):
                    raise ValueError('Invalid upstream session identifier')
                if upstream_session is not None and received_session != upstream_session:
                    raise ValueError('Upstream session identifier changed')
                if upstream_session is None and not allow_session_creation:
                    if outgoing.get("method") != "initialize":
                        raise ValueError('Stateful upstreams are unsupported')
                    # Some servers (for example GitHub's) issue a session at
                    # initialize yet serve requests without it. Never send it;
                    # close it below. A server that truly needs it fails closed
                    # on the next request.
                    advisory_session.append(received_session)
                if allow_session_creation and session_out is not None:
                    session_out.append(received_session)
            if "id" not in outgoing:
                if response.status_code != 202:
                    raise ValueError("Upstream did not acknowledge notification")
                return None
            if response.status_code != 200:
                raise ValueError("Upstream returned no RPC result")
            content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if content_type not in {"application/json", "text/event-stream"}:
                raise ValueError("Unsupported upstream response type")
            chunks, size = [], 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > cfg.mcp_max_response_bytes:
                    raise ValueError("Upstream response exceeds limit")
                chunks.append(chunk)
            body = b"".join(chunks)
            if size_out is not None:
                size_out.append(size)
            payload = _decode_finite_sse(body) if content_type == "text/event-stream" else json.loads(body)
            if (not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0"
                    or type(payload.get("id")) is not type(outgoing["id"])
                    or payload.get("id") != outgoing["id"]
                    or ("result" in payload) == ("error" in payload)
                    or "method" in payload):
                raise ValueError("Invalid upstream response envelope")
            if "error" in payload:
                error = payload["error"]
                if not isinstance(error, dict) or type(error.get("code")) is not int or not isinstance(error.get("message"), str):
                    raise ValueError("Invalid upstream error")
            if outgoing["method"] == "initialize" and "result" in payload:
                result = payload["result"]
                if not isinstance(result, dict) or result.get("protocolVersion") != LEGACY_VERSION:
                    raise ValueError("Upstream negotiated an unsupported protocol")
                # Do not advertise capabilities for methods this gateway rejects:
                # resources/prompts only when approved here and offered upstream.
                result["capabilities"] = gateway_capabilities(
                    approved, result["capabilities"] if isinstance(result.get("capabilities"), dict) else {})
            if receipt_out is not None and "x-evilgum-receipt" in response.headers:
                receipt = response.headers["x-evilgum-receipt"]
                if len(receipt) > 16384:
                    raise ValueError("Provider receipt too large")
                receipt_out.append(receipt)
            _validate_upstream_result(payload, message["method"], upstream_version)
            payload = _bridge_response(payload, message["method"], protocol_version, upstream_version)
            _validate_upstream_result(payload, message["method"], protocol_version)
            if allow_session_creation and not received_session:
                raise ValueError('Upstream did not create a session')
            return payload
    advisory_session = []
    try:
        return await asyncio.wait_for(exchange(), timeout=cfg.mcp_upstream_timeout_seconds)
    finally:
        if advisory_session:
            from interceptor.upstream_sessions import close_upstream_session
            try:
                await close_upstream_session(client, cfg, advisory_session[0])
            except Exception:
                # The identifier is never reused or exposed; the upstream expires it.
                logging.getLogger(__name__).warning('Unused upstream session could not be closed')
