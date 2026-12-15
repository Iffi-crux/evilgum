"""Approval rules for MCP resources and prompts.

Resources and prompts are opt-in: nothing is readable or retrievable unless an
operator (or a customer review) pinned the exact listed definition. Pins are
hashes of the security-relevant definition surface, exactly like tool pins, so
a changed description, argument list, URI or template is drift.

Resource templates are matched with RFC 6570 level-1 simple expansion only.
Each variable value must be one path-safe segment: no "/", "\\", "?", "#",
"..", control characters or percent-encoded separators. Local and inline
schemes (file:, data:, ...) are never reachable through a template; such a URI
is readable only when that exact URI was approved.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

MAX_URI_CHARS = 2048
MAX_TEMPLATE_CHARS = 1024
MAX_VARIABLE_CHARS = 256
MAX_PROMPT_ARGUMENTS = 32
MAX_ARGUMENT_CHARS = 4096
MAX_ARGUMENTS_TOTAL_CHARS = 16384
MAX_NAME_CHARS = 128

# Never matched through a template: these reach local files or inline payloads.
TEMPLATE_DENIED_SCHEMES = frozenset({
    "file", "data", "javascript", "vbscript", "jar", "blob", "filesystem", "about",
})

_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_VARIABLE_NAME = re.compile(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*")
_EXPRESSION = re.compile(r"\{([^{}]*)\}")
# Characters an expanded simple variable can contain (unreserved + pct-encoded),
# plus sub-delims some servers leave unescaped. Never "/", "?" or "#".
_VALUE = r"([A-Za-z0-9\-._~%!$&'()*+,;=:@]+)"


def _canonical(surface: Dict[str, Any]) -> str:
    encoded = json.dumps(surface, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _with_title(surface: Dict[str, Any], item: Dict[str, Any]) -> Dict[str, Any]:
    # Like optional tool fields: absent stays compatible, present is pinned.
    if "title" in item:
        surface["title"] = item.get("title")
    return surface


def compute_prompt_hash(prompt: Dict[str, Any]) -> str:
    return _canonical(_with_title({
        "kind": "prompt", "name": prompt.get("name"),
        "description": prompt.get("description"), "arguments": prompt.get("arguments"),
    }, prompt))


def compute_resource_hash(resource: Dict[str, Any]) -> str:
    # size and annotations (lastModified, priority) change with content and are
    # not part of what was approved; uri, name, description and type are.
    return _canonical(_with_title({
        "kind": "resource", "uri": resource.get("uri"), "name": resource.get("name"),
        "description": resource.get("description"), "mimeType": resource.get("mimeType"),
    }, resource))


def compute_template_hash(template: Dict[str, Any]) -> str:
    return _canonical(_with_title({
        "kind": "resource-template", "uriTemplate": template.get("uriTemplate"),
        "name": template.get("name"), "description": template.get("description"),
        "mimeType": template.get("mimeType"),
    }, template))


def valid_uri(uri: Any) -> bool:
    """A concrete resource URI: bounded printable ASCII with a scheme."""
    return (isinstance(uri, str) and 1 <= len(uri) <= MAX_URI_CHARS
            and all(33 <= ord(c) <= 126 for c in uri)
            and _SCHEME.match(uri) is not None)


def uri_scheme(uri: str) -> str:
    match = _SCHEME.match(uri)
    return match.group(0)[:-1].lower() if match else ""


def parse_template(template: Any) -> List[Tuple[str, str]]:
    """Split a level-1 template into ("lit", text) / ("var", name) parts.

    Raises ValueError for anything beyond simple {var} expansion (operators,
    prefix or explode modifiers, variable lists), adjacent variables (which
    make matching ambiguous), a variable inside the scheme, or a denied scheme.
    """
    if (not isinstance(template, str) or not 1 <= len(template) <= MAX_TEMPLATE_CHARS
            or not all(33 <= ord(c) <= 126 for c in template)):
        raise ValueError("Invalid resource template")
    parts: List[Tuple[str, str]] = []
    position = 0
    for match in _EXPRESSION.finditer(template):
        literal = template[position:match.start()]
        if "{" in literal or "}" in literal:
            raise ValueError("Invalid resource template")
        if literal:
            parts.append(("lit", literal))
        elif parts and parts[-1][0] == "var":
            raise ValueError("Adjacent template variables are unsupported")
        if not _VARIABLE_NAME.fullmatch(match.group(1)):
            raise ValueError("Only RFC 6570 level-1 simple expansion is supported")
        parts.append(("var", match.group(1)))
        position = match.end()
    tail = template[position:]
    if "{" in tail or "}" in tail:
        raise ValueError("Invalid resource template")
    if tail:
        parts.append(("lit", tail))
    if not any(kind == "var" for kind, _ in parts):
        raise ValueError("A resource template needs at least one variable")
    if not parts or parts[0][0] != "lit":
        raise ValueError("A resource template must begin with a literal scheme")
    scheme = _SCHEME.match(parts[0][1])
    if scheme is None:
        raise ValueError("A resource template must begin with a literal scheme")
    if scheme.group(0)[:-1].lower() in TEMPLATE_DENIED_SCHEMES:
        raise ValueError("This scheme is only readable by exact URI approval")
    return parts


def _safe_segment(raw: str) -> bool:
    if not 1 <= len(raw) <= MAX_VARIABLE_CHARS or ".." in raw:
        return False
    # Every "%" must start a valid escape; the decoded value is checked again so
    # an encoded separator (%2f, %5c, %3f, %23) or double encoding (%25) fails.
    if re.search(r"%(?![0-9A-Fa-f]{2})", raw):
        return False
    decoded = unquote(raw, errors="strict") if "%" in raw else raw
    if decoded in (".", "..") or ".." in decoded:
        return False
    return not any(c in "/\\?#%" or ord(c) < 32 or ord(c) == 127 for c in decoded)


def match_template(template: str, uri: str) -> Optional[Dict[str, str]]:
    """Return the variable values when uri is a safe expansion of template."""
    try:
        parts = parse_template(template)
    except ValueError:
        return None
    if not valid_uri(uri):
        return None
    pattern = "".join(re.escape(text) if kind == "lit" else _VALUE for kind, text in parts)
    match = re.fullmatch(pattern, uri)
    if match is None:
        return None
    names = [text for kind, text in parts if kind == "var"]
    values: Dict[str, str] = {}
    for name, raw in zip(names, match.groups()):
        try:
            if not _safe_segment(raw):
                return None
        except UnicodeDecodeError:
            return None
        # A repeated variable must expand to the same value everywhere.
        if values.setdefault(name, raw) != raw:
            return None
    return values


def prompt_argument_spec(prompt: Dict[str, Any]) -> Dict[str, bool]:
    """Declared argument names -> required, or ValueError for a bad definition."""
    arguments = prompt.get("arguments", [])
    if arguments is None:
        arguments = []
    if not isinstance(arguments, list) or len(arguments) > MAX_PROMPT_ARGUMENTS:
        raise ValueError("Unsupported prompt arguments")
    spec: Dict[str, bool] = {}
    for argument in arguments:
        if not isinstance(argument, dict):
            raise ValueError("Unsupported prompt arguments")
        name = argument.get("name")
        required = argument.get("required", False)
        description = argument.get("description")
        if (not isinstance(name, str) or not 1 <= len(name) <= MAX_NAME_CHARS or name in spec
                or type(required) is not bool
                or (description is not None and (not isinstance(description, str) or len(description) > 4096))):
            raise ValueError("Unsupported prompt arguments")
        spec[name] = required
    return spec


def check_prompt_arguments(spec: Dict[str, bool], arguments: Any) -> Optional[str]:
    """Return a denial reason, or None when the arguments are acceptable."""
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return "Prompt arguments must be an object"
    if len(arguments) > MAX_PROMPT_ARGUMENTS:
        return "Too many prompt arguments"
    total = 0
    for name, value in arguments.items():
        if name not in spec:
            return "Undeclared prompt argument"
        if not isinstance(value, str):
            return "Prompt arguments must be strings"
        if len(value) > MAX_ARGUMENT_CHARS:
            return "Prompt argument too large"
        total += len(value)
    if total > MAX_ARGUMENTS_TOTAL_CHARS:
        return "Prompt arguments too large"
    if any(required and name not in arguments for name, required in spec.items()):
        return "Required prompt argument missing"
    return None
