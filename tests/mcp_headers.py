"""Independent MCP 2026-07-28 standard-header helpers for tests.

Deliberately not imported from interceptor.mcp_transport, so the tests check
the gateway's encoding against a separate reading of the specification:
Mcp-Method on every request; Mcp-Name from params.name (tools/call,
prompts/get) or params.uri (resources/read); values outside visible ASCII,
with surrounding whitespace, or that look like an encoded value are sent as
``=?base64?<base64 of UTF-8>?=``.
"""
import base64

NAME_SOURCE = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}


def header_text(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return value


def encode(value):
    text = header_text(value)
    plain = (all(c == "\t" or 0x20 <= ord(c) <= 0x7E for c in text) and text == text.strip(" \t")
             and not (text.startswith("=?base64?") and text.endswith("?=")))
    return text if plain else "=?base64?" + base64.b64encode(text.encode("utf-8")).decode("ascii") + "?="


def decode(raw):
    if raw.startswith("=?base64?") and raw.endswith("?=") and len(raw) >= 11:
        return base64.b64decode(raw[9:-2], validate=True).decode("utf-8")
    return raw


def routing_headers(body):
    """The standard headers a compliant modern client sends for ``body``."""
    method = body["method"]
    headers = {"Mcp-Method": method}
    key = NAME_SOURCE.get(method)
    if key is not None:
        headers["Mcp-Name"] = encode(body["params"][key])
    return headers


def add_standard_headers(request):
    """Behave as a compliant 2026-07-28 client: add Mcp-Method/Mcp-Name derived
    from the JSON body of an httpx request when the test did not set them.
    Headers a test sets explicitly are never changed."""
    import json
    if request.method != "POST" or request.headers.get("mcp-protocol-version") != "2026-07-28":
        return
    if "mcp-method" in request.headers:
        return
    try:
        body = json.loads(request.content)
    except ValueError:
        return
    if not isinstance(body, dict) or not isinstance(body.get("method"), str):
        return
    try:
        headers = routing_headers(body)
    except Exception:
        headers = {"Mcp-Method": body["method"]}
    for name, value in headers.items():
        request.headers[name] = value
