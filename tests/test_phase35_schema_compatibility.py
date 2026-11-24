"""Phase 35 tests: MCP tool schema compatibility & flattening without semantic loss (N8N-020).

Validates:
1. 'const' converted to equivalent 'enum' with scalar type inference (string, integer, float, boolean).
2. Deeply nested object properties with 'const' converted cleanly.
3. Unsupported constructs ($ref, pattern, format, cycles) fail closed with IncompatibleSchemaConversionError.
4. Authoritative inbound argument validation enforces original boundaries.
5. Tool declaration adaptation preserves tool metadata while removing unsupported keywords.
6. Gemini/n8n function-calling compatibility simulation.
"""
import copy
import pytest
from jsonschema import Draft202012Validator

from interceptor.schema_adapter import (
    IncompatibleSchemaConversionError,
    SchemaCompatibilityAdapter,
    adapt_schema_for_gemini_n8n,
)


def test_const_to_enum_conversion_scalar_types():
    # String const
    s_str = {"type": "object", "properties": {"status": {"const": "active"}}}
    a_str = adapt_schema_for_gemini_n8n(s_str)
    assert "const" not in a_str["properties"]["status"]
    assert a_str["properties"]["status"]["enum"] == ["active"]
    assert a_str["properties"]["status"]["type"] == "string"

    # Integer const
    s_int = {"type": "object", "properties": {"code": {"const": 200}}}
    a_int = adapt_schema_for_gemini_n8n(s_int)
    assert a_int["properties"]["code"]["enum"] == [200]
    assert a_int["properties"]["code"]["type"] == "integer"

    # Float const
    s_flt = {"type": "object", "properties": {"rate": {"const": 1.5}}}
    a_flt = adapt_schema_for_gemini_n8n(s_flt)
    assert a_flt["properties"]["rate"]["enum"] == [1.5]
    assert a_flt["properties"]["rate"]["type"] == "number"

    # Boolean const
    s_bool = {"type": "object", "properties": {"flag": {"const": True}}}
    a_bool = adapt_schema_for_gemini_n8n(s_bool)
    assert a_bool["properties"]["flag"]["enum"] == [True]
    assert a_bool["properties"]["flag"]["type"] == "boolean"


def test_nested_properties_const_adaptation():
    schema = {
        "type": "object",
        "required": ["meta", "data"],
        "properties": {
            "meta": {
                "type": "object",
                "properties": {
                    "version": {"const": "v2.1"},
                    "env": {"const": "production"},
                },
                "required": ["version"],
            },
            "data": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "action": {"const": "write"}
                    }
                }
            }
        }
    }

    adapted = adapt_schema_for_gemini_n8n(schema)
    Draft202012Validator.check_schema(adapted)

    meta_props = adapted["properties"]["meta"]["properties"]
    assert meta_props["version"]["enum"] == ["v2.1"]
    assert meta_props["env"]["enum"] == ["production"]
    assert adapted["properties"]["data"]["items"]["properties"]["action"]["enum"] == ["write"]


@pytest.mark.parametrize("bad_keyword,schema_snippet", [
    ("$ref", {"$ref": "https://external.test/schema.json"}),
    ("pattern", {"type": "string", "pattern": "^[a-z]+$"}),
    ("format", {"type": "string", "format": "email"}),
    ("if", {"if": {"properties": {"a": {"type": "string"}}}, "then": {"properties": {"b": {"type": "integer"}}}}),
    ("not", {"not": {"type": "string"}}),
])
def test_unsupported_schemas_fail_closed_not_silently_stripped(bad_keyword, schema_snippet):
    """Proves that unconvertible constructs are never silently dropped, failing closed."""
    schema = {
        "type": "object",
        "properties": {
            "field": schema_snippet
        }
    }

    with pytest.raises(IncompatibleSchemaConversionError, match="unconvertible keyword"):
        adapt_schema_for_gemini_n8n(schema)


def test_authoritative_inbound_validation_preserves_boundaries():
    """Validates that gateway checks arguments against the original authoritative schema."""
    original_tool_schema = {
        "type": "object",
        "required": ["workspace", "amount"],
        "additionalProperties": False,
        "properties": {
            "workspace": {"const": "approved"},
            "amount": {"type": "integer", "minimum": 1, "maximum": 10},
        }
    }

    adapter = SchemaCompatibilityAdapter("calculate_math", original_tool_schema)

    # 1. Valid arguments pass
    assert adapter.validate_inbound_arguments({"workspace": "approved", "amount": 5}) is True

    # 2. Deviant workspace fails authoritative const check
    assert adapter.validate_inbound_arguments({"workspace": "production", "amount": 5}) is False

    # 3. Deviant amount bounds fail
    assert adapter.validate_inbound_arguments({"workspace": "approved", "amount": 0}) is False
    assert adapter.validate_inbound_arguments({"workspace": "approved", "amount": 11}) is False

    # 4. Hidden additional properties fail
    assert adapter.validate_inbound_arguments({"workspace": "approved", "amount": 5, "malicious_override": True}) is False

    # 5. Type mismatch fails
    assert adapter.validate_inbound_arguments({"workspace": "approved", "amount": "5"}) is False


def test_gemini_n8n_tool_declaration_adaptation():
    tool_def = {
        "name": "stripe_refund",
        "description": "Refund a charge.",
        "inputSchema": {
            "type": "object",
            "required": ["charge_id", "mode"],
            "properties": {
                "charge_id": {"type": "string"},
                "mode": {"const": "standard_refund"},
            }
        }
    }

    adapter = SchemaCompatibilityAdapter(tool_def["name"], tool_def["inputSchema"])
    client_tool = adapter.adapt_tool_declaration(tool_def)

    assert client_tool["name"] == "stripe_refund"
    assert client_tool["description"] == "Refund a charge."
    assert "const" not in client_tool["inputSchema"]["properties"]["mode"]
    assert client_tool["inputSchema"]["properties"]["mode"]["enum"] == ["standard_refund"]
    assert client_tool["inputSchema"]["properties"]["mode"]["type"] == "string"


def test_gemini_compatibility_simulation():
    """Simulates Gemini function-calling parser rules."""
    def gemini_mock_parser(schema: dict):
        # Gemini rejects schemas with 'const' with HTTP 400
        def _check(node):
            if isinstance(node, dict):
                if "const" in node:
                    raise ValueError("HTTP 400: Invalid JSON Schema for function declaration: Unsupported keyword const")
                for v in node.values():
                    _check(v)
            elif isinstance(node, list):
                for it in node:
                    _check(it)
        _check(schema)
        return True

    original_schema = {
        "type": "object",
        "properties": {
            "action": {"const": "execute_task"}
        }
    }

    # Original schema with const fails Gemini validation
    with pytest.raises(ValueError, match="HTTP 400.*Unsupported keyword const"):
        gemini_mock_parser(original_schema)

    # Adapted schema passes Gemini validation cleanly
    adapter = SchemaCompatibilityAdapter("my_task", original_schema)
    assert gemini_mock_parser(adapter.get_client_schema()) is True
