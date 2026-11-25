"""Bounded, offline JSON Schema validation without silently dropping constraints.

This intentionally supports a documented subset of draft 2020-12. References,
regexes and formats are rejected, not flattened or fetched from the network.
Lowercase vendor extension keys (``x-...``, for example GitHub's
``x-mcp-header``) are annotations: never interpreted, never traversed as
schemas, and still covered by the tool's schema pin.
"""
from copy import deepcopy
import math
import re
from jsonschema import Draft202012Validator

SCALARS = {'type', 'enum', 'const', 'required', 'minimum', 'maximum',
           'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf', 'minLength',
           'maxLength', 'minItems', 'maxItems', 'uniqueItems', 'minProperties',
           'maxProperties', 'title', 'description', 'default', 'examples',
           'deprecated', 'readOnly', 'writeOnly', '$comment'}
CHILDREN = {'items', 'additionalProperties', 'not', 'if', 'then', 'else'}
LISTS = {'allOf', 'anyOf', 'oneOf', 'prefixItems'}
DIALECT = 'https://json-schema.org/draft/2020-12/schema'
VENDOR_EXTENSION = re.compile(r'x-[a-z0-9]+(?:-[a-z0-9]+)*')


def bounded_json(value, *, budget=4096, depth=24):
    pending = [(value, 0)]
    while pending:
        item, level = pending.pop()
        budget -= 1
        if budget < 0 or level > depth:
            raise ValueError('JSON complexity limit exceeded')
        if isinstance(item, dict):
            if any(not isinstance(k, str) or len(k) > 16384 for k in item):
                raise ValueError('Invalid JSON keys')
            pending.extend((v, level + 1) for v in item.values())
        elif isinstance(item, list):
            pending.extend((v, level + 1) for v in item)
        elif isinstance(item, str):
            if len(item) > 16384:
                raise ValueError('JSON string limit exceeded')
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError('Nonfinite JSON number')
        elif item is not None and not isinstance(item, (str, int, float, bool)):
            raise ValueError('Not a JSON value')


def compile_input_schema(schema):
    bounded_json(schema, budget=1024, depth=20)
    pending = [schema]
    while pending:
        node = pending.pop()
        if isinstance(node, bool):
            continue
        if not isinstance(node, dict):
            raise ValueError('Invalid input schema')
        for key, value in node.items():
            if key in SCALARS or VENDOR_EXTENSION.fullmatch(key):
                continue
            if key == '$schema':
                if value != DIALECT:
                    raise ValueError('Unsupported schema dialect')
            elif key in CHILDREN:
                pending.append(value)
            elif key in LISTS:
                if not isinstance(value, list):
                    raise ValueError('Invalid schema alternatives')
                pending.extend(value)
            elif key == 'properties':
                if not isinstance(value, dict):
                    raise ValueError('Invalid properties')
                pending.extend(value.values())
            else:
                raise ValueError('Unsupported schema keyword')
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(deepcopy(schema))


def accepts(validator, arguments):
    try:
        bounded_json(arguments)
        return validator.is_valid(arguments)
    except Exception:
        return False
