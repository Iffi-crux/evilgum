"""MCP tool schema compatibility & flattening without semantic loss (N8N-020).

Adapts MCP JSON Schema parameter definitions for Gemini and n8n function-calling
compatibility without silently dropping security constraints or validation boundaries.
Specifically converts 'const' into equivalent single-element 'enum' arrays with
type inference, while strictly rejecting unconvertible constructs (e.g. $ref).
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, List, Optional
from jsonschema import Draft202012Validator

from interceptor.input_schema import accepts, bounded_json, compile_input_schema


class SchemaCompatibilityError(ValueError):
    """Base exception for schema compatibility errors."""


class IncompatibleSchemaConversionError(SchemaCompatibilityError):
    """Raised when a schema construct cannot be converted without losing security semantics."""


UNSUPPORTED_CONSTRUCTS = {
    "$ref", "$defs", "definitions", "pattern", "format",
    "if", "then", "else", "not",
}


def _infer_type(val: Any) -> str:
    """Infers the JSON Schema scalar type for a constant value."""
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    raise IncompatibleSchemaConversionError(f"Cannot infer schema type for value: {val!r}")


def adapt_schema_for_gemini_n8n(schema: Dict[str, Any]) -> Dict[str, Any]:
    """Adapts a JSON Schema for Gemini / n8n compatibility.
    
    Converts 'const' to 'enum: [val]' with inferred type.
    Fails closed with IncompatibleSchemaConversionError if any construct cannot be
    safely converted without preserving validation semantics.
    """
    bounded_json(schema, budget=1024, depth=20)
    adapted = deepcopy(schema)

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            # Check for unconvertible constructs that would silently weaken validation
            for keyword in UNSUPPORTED_CONSTRUCTS:
                if keyword in node:
                    raise IncompatibleSchemaConversionError(
                        f"Schema contains unconvertible keyword '{keyword}'; conversion rejected to preserve validation boundaries"
                    )

            # Convert 'const' to equivalent 'enum'
            if "const" in node:
                const_val = node.pop("const")
                node["enum"] = [const_val]
                if "type" not in node:
                    node["type"] = _infer_type(const_val)

            # Traverse child structures
            if "properties" in node and isinstance(node["properties"], dict):
                for p in node["properties"].values():
                    _walk(p)

            if "items" in node:
                _walk(node["items"])

            if "prefixItems" in node and isinstance(node["prefixItems"], list):
                for it in node["prefixItems"]:
                    _walk(it)

            if "additionalProperties" in node and isinstance(node["additionalProperties"], dict):
                _walk(node["additionalProperties"])

            for combinator in ["allOf", "anyOf", "oneOf"]:
                if combinator in node and isinstance(node[combinator], list):
                    for sub in node[combinator]:
                        _walk(sub)

        elif isinstance(node, list):
            for it in node:
                _walk(it)

    _walk(adapted)
    Draft202012Validator.check_schema(adapted)
    return adapted


class SchemaCompatibilityAdapter:
    """Manages dual-layer schema compatibility: outbound client projection and inbound authoritative validation."""

    def __init__(self, tool_name: str, original_schema: Dict[str, Any]):
        self.tool_name = tool_name
        self.original_schema = deepcopy(original_schema)
        # Authoritative server-side validator enforcing original schema (with const)
        self.authoritative_validator = compile_input_schema(self.original_schema)
        # Client-facing compatible schema (with const converted to enum)
        self.client_schema = adapt_schema_for_gemini_n8n(self.original_schema)

    def get_client_schema(self) -> Dict[str, Any]:
        """Returns the Gemini/n8n compatible schema declaration."""
        return deepcopy(self.client_schema)

    def adapt_tool_declaration(self, tool_def: Dict[str, Any]) -> Dict[str, Any]:
        """Returns a copy of the tool declaration with inputSchema adapted for Gemini/n8n."""
        adapted_tool = deepcopy(tool_def)
        adapted_tool["inputSchema"] = self.get_client_schema()
        return adapted_tool

    def validate_inbound_arguments(self, arguments: Dict[str, Any]) -> bool:
        """Validates inbound tool arguments against the authoritative original schema."""
        return accepts(self.authoritative_validator, arguments)

