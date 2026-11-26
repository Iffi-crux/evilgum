"""Wider MCP schema support (format, safe pattern, local $ref, draft-07) without
weakening argument enforcement. Every positive case also proves a violating
argument is still rejected; every negative case proves the schema is refused
rather than silently loosened."""
import copy
import re
import time

import pytest
from jsonschema.exceptions import SchemaError

from interceptor.input_schema import accepts, compile_input_schema
from interceptor.schema_lock import SchemaLock, compute_hash


def _rejects(schema, match=None):
    # Allow-list refusals are ValueError; metaschema refusals are SchemaError.
    with pytest.raises((ValueError, SchemaError), match=match):
        compile_input_schema(schema)


# ---------------------------------------------------------------- format
def test_format_compiles_but_is_annotation_only():
    v = compile_input_schema({'type': 'object', 'additionalProperties': False, 'properties': {
        'when': {'type': 'string', 'format': 'date-time'},
        'url': {'type': 'string', 'format': 'uri', 'pattern': '^https://'}}})
    # Not enforced (documented): arbitrary text passes the format keyword.
    assert accepts(v, {'when': 'yesterday-ish'})
    # Enforced constraints next to format still apply.
    assert not accepts(v, {'when': 5})
    assert accepts(v, {'url': 'https://example.test/x'})
    assert not accepts(v, {'url': 'http://example.test/x'})
    assert not accepts(v, {'extra': 1})


# ---------------------------------------------------------------- pattern
def test_safe_pattern_is_enforced():
    v = compile_input_schema({'type': 'string', 'pattern': '^[a-z0-9_-]{3,16}$'})
    assert accepts(v, 'team_alpha-1')
    assert not accepts(v, 'Team Alpha')
    assert not accepts(v, 'ab')
    assert not accepts(v, 'a' * 17)


def test_pattern_uses_ecma_semantics_not_python_quirks():
    # Python's ``$`` also matches before a trailing newline and ``\d`` is Unicode;
    # enforcing with those quirks would accept values a JSON Schema validator rejects.
    assert re.search('^[a-z]+$', 'abc\n')
    assert not accepts(compile_input_schema({'pattern': '^[a-z]+$'}), 'abc\n')
    digits = compile_input_schema({'pattern': r'^\d+$'})
    assert accepts(digits, '123') and not accepts(digits, '١٢')
    line = compile_input_schema({'pattern': '^.+$'})
    assert accepts(line, 'one line') and not accepts(line, 'a\rb') and not accepts(line, 'a b')
    word = compile_input_schema({'pattern': r'^\w+$'})
    assert accepts(word, 'abc_1') and not accepts(word, 'é')
    space = compile_input_schema({'pattern': r'^\S+$'})
    assert accepts(space, 'abc') and not accepts(space, 'a b')


def test_pattern_properties_enforced_consistently_with_additional_properties():
    v = compile_input_schema({'type': 'object', 'additionalProperties': False,
                              'patternProperties': {'^x_[a-z]+$': {'type': 'integer', 'maximum': 5}}})
    assert accepts(v, {'x_a': 1})
    assert not accepts(v, {'x_a': 9})
    assert not accepts(v, {'x_a': 'one'})
    assert not accepts(v, {'y': 1})
    # Key with trailing newline neither matches the pattern nor escapes additionalProperties.
    assert not accepts(v, {'x_a\n': 'anything'})


REDOS_OR_UNSUPPORTED = [
    '(a+)+$', '(a*)*', '(a|aa)+', '(.*a){20}', '^(a?)+$',        # nested / ambiguous repetition
    'a*a*b', '^a*a*$', r'^\w+\s?\w+$', '.*x', '[a-z]+$',          # polynomial backtracking
    '^' + '(a|a)' * 9 + '$',                                      # exponential alternation
    r'(a)\1', '(?=a)', '(?!a)', '(?<=a)b', '(?<!a)b',             # backreference / lookaround
    'a++', '(?>a)', r'\Aa', r'a\Z', '(?i)a', '(?P<n>a)', 'a{,5}',  # possessive/atomic/Python-only
    '[]a]', r'\bword', '(', 'a' * 513, 7,
]


@pytest.mark.parametrize('pattern', REDOS_OR_UNSUPPORTED)
def test_redos_and_unsupported_patterns_rejected(pattern):
    _rejects({'type': 'string', 'pattern': pattern}, 'Unsupported schema keyword')
    if isinstance(pattern, str):
        _rejects({'type': 'object', 'patternProperties': {pattern: {}}}, 'Unsupported schema keyword')


def test_pattern_length_boundary():
    assert accepts(compile_input_schema({'pattern': 'a' * 512}), 'a' * 512)
    _rejects({'pattern': 'a' * 513}, 'Unsupported schema keyword')


@pytest.mark.parametrize('pattern', [
    r'^[0-9a-f]{32}$', r'^\d{4}-\d{2}-\d{2}$', r'^[CGD][A-Z0-9]{8,}$', r'^https?://',
    r'^[^@\s]+@[^@\s]+$', r'^[A-Za-z0-9_.-]+$', '^.+$', r'^(?:foo|bar)$', r'^(?:ab)+c$', 'abc',
])
def test_accepted_patterns_stay_fast_on_hostile_input(pattern):
    v = compile_input_schema({'type': 'string', 'pattern': pattern})
    started = time.perf_counter()
    for hostile in ('a' * 16000 + '!', '@' * 16000 + '\n', 'ab' * 8000 + '\r', '-' * 16000):
        accepts(v, hostile)
    assert time.perf_counter() - started < 2.0


# ---------------------------------------------------------------- local $ref
PYDANTIC_STYLE = {
    '$defs': {
        'Small': {'type': 'integer', 'maximum': 5},
        'Item': {'type': 'object', 'additionalProperties': False, 'required': ['qty'],
                 'properties': {'qty': {'$ref': '#/$defs/Small'}, 'sku': {'type': 'string', 'pattern': '^[A-Z]{3}$'}}},
    },
    'type': 'object', 'additionalProperties': False, 'required': ['item'],
    'properties': {'item': {'$ref': '#/$defs/Item', 'description': 'line item'},
                   'items': {'type': 'array', 'items': {'$ref': '#/$defs/Item'}}},
}


def test_local_ref_inlined_and_constraint_enforced():
    v = compile_input_schema(PYDANTIC_STYLE)
    assert accepts(v, {'item': {'qty': 5, 'sku': 'ABC'}, 'items': [{'qty': 1}]})
    assert not accepts(v, {'item': {'qty': 6}})                  # maximum from inlined $ref
    assert not accepts(v, {'item': {'qty': '5'}})                # type from inlined $ref
    assert not accepts(v, {'item': {'qty': 1, 'sku': 'abc'}})    # pattern inside definition
    assert not accepts(v, {'item': {'qty': 1, 'hidden': True}})  # additionalProperties inside definition
    assert not accepts(v, {'item': {'qty': 1}, 'items': [{'qty': 9}]})
    assert '$ref' not in str(v.schema) and '$defs' not in v.schema


def test_definitions_keyword_and_root_ref_via_schema_lock():
    tool = {'name': 'create_page', 'description': 'zod-style', 'inputSchema': {
        '$schema': 'http://json-schema.org/draft-07/schema#', '$ref': '#/definitions/Args',
        'definitions': {'Args': {'type': 'object', 'additionalProperties': False, 'required': ['parent'],
                                 'properties': {'parent': {'type': 'string', 'format': 'uuid'},
                                                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 5}}}}}}
    lock = SchemaLock({tool['name']: compute_hash(tool)})
    assert lock.check(tool).ok
    assert lock.declared_parameters('create_page') == frozenset({'parent', 'limit'})
    assert lock.check_arguments('create_page', {'parent': 'p', 'limit': 5}).ok
    assert not lock.check_arguments('create_page', {'parent': 'p', 'limit': 6}).ok
    assert not lock.check_arguments('create_page', {'limit': 1}).ok
    assert not lock.check_arguments('create_page', {'parent': 'p', 'other': 1}).ok


def test_ref_with_sibling_constraints_is_a_conjunction_in_2020_12():
    v = compile_input_schema({'$defs': {'Small': {'type': 'integer', 'maximum': 5}},
                              '$ref': '#/$defs/Small', 'minimum': 2})
    assert accepts(v, 3)
    assert not accepts(v, 1) and not accepts(v, 6) and not accepts(v, 'x')


def test_draft07_ref_with_sibling_constraints_rejected():
    # draft-07 ignores $ref siblings; enforcing or dropping them would both change meaning.
    _rejects({'$schema': 'http://json-schema.org/draft-07/schema#',
              'definitions': {'A': {'type': 'integer'}}, '$ref': '#/definitions/A', 'maximum': 3})


def _chain(length):
    defs = {f'D{i}': {'$ref': f'#/$defs/D{i + 1}'} for i in range(length - 1)}
    defs[f'D{length - 1}'] = {'type': 'integer', 'maximum': 1}
    return {'$defs': defs, '$ref': '#/$defs/D0'}


def test_ref_chain_depth_limit():
    v = compile_input_schema(_chain(20))
    assert accepts(v, 1) and not accepts(v, 2)
    _rejects(_chain(21), 'depth')


@pytest.mark.parametrize('schema', [
    {'$ref': '#/$defs/A', '$defs': {'A': {'$ref': '#/$defs/A'}}},
    {'$ref': '#/$defs/A', '$defs': {'A': {'properties': {'b': {'$ref': '#/$defs/B'}}},
                                    'B': {'items': {'$ref': '#/$defs/A'}}}},
    {'$defs': {'Unused': {'anyOf': [{'$ref': '#/$defs/Unused'}]}}, 'type': 'string'},
])
def test_recursive_refs_rejected(schema):
    _rejects(schema, 'Recursive')


@pytest.mark.parametrize('ref', [
    'http://169.254.169.254/latest/meta-data/', 'https://example.test/schema.json#/$defs/A',
    'file:///etc/passwd', 'urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66', 'other.json#/$defs/A',
    '#', '#/properties/a', '#/$defs/A/properties/x', '#/$defs/a~1b', '#/$defs/a%25b', '#/$defs/',
    '#/definitions/A', 'A', '#A', '#/$defs/Missing',
])
def test_non_local_or_unsupported_refs_rejected(ref):
    _rejects({'$defs': {'A': {'type': 'integer'}, 'a/b': {'type': 'integer'}},
              'properties': {'a': {'$ref': ref}}})


def test_id_based_and_nested_definitions_rejected():
    _rejects({'$id': 'https://example.test/root', '$defs': {'A': {'type': 'integer'}}, '$ref': 'A'})
    _rejects({'$defs': {'A': {'$id': 'A', 'type': 'integer'}}, '$ref': '#/$defs/A'})
    _rejects({'properties': {'a': {'$defs': {'B': {}}, '$ref': '#/$defs/B'}}})


def test_unreferenced_unsupported_definition_rejected():
    _rejects({'$defs': {'Unused': {'$ref': 'https://example.test/x'}}, 'type': 'string'})
    _rejects({'$defs': {'Unused': {'pattern': '(a+)+$'}}, 'type': 'string'})


def test_exponential_ref_expansion_bounded():
    defs = {f'D{i}': {'allOf': [{'$ref': f'#/$defs/D{i + 1}'}, {'$ref': f'#/$defs/D{i + 1}'}]} for i in range(16)}
    defs['D16'] = {'type': 'integer'}
    started = time.perf_counter()
    _rejects({'$defs': defs, '$ref': '#/$defs/D0'}, 'limit')
    assert time.perf_counter() - started < 2.0


def test_ref_inside_annotation_or_data_is_inert():
    v = compile_input_schema({'type': 'object', 'default': {'$ref': 'http://169.254.169.254/'},
                              'properties': {'a': {'const': {'$ref': '#/$defs/X'}}}})
    assert accepts(v, {'a': {'$ref': '#/$defs/X'}}) and not accepts(v, {'a': 1})


# ---------------------------------------------------------------- dialects
@pytest.mark.parametrize('uri', [
    'http://json-schema.org/draft-07/schema#', 'http://json-schema.org/draft-07/schema',
    'https://json-schema.org/draft-07/schema', 'https://json-schema.org/draft-07/schema#',
])
def test_draft07_dialect_accepted_and_enforced(uri):
    v = compile_input_schema({'$schema': uri, 'type': 'object', 'additionalProperties': False,
                              'properties': {'n': {'type': 'integer', 'exclusiveMaximum': 3},
                                             'tags': {'type': 'array', 'items': {'type': 'string'}}}})
    assert accepts(v, {'n': 2, 'tags': ['a']})
    assert not accepts(v, {'n': 3})
    assert not accepts(v, {'tags': [1]})
    assert not accepts(v, {'x': 1})


@pytest.mark.parametrize('schema', [
    {'items': [{'type': 'string'}]},                         # draft-07 tuple items
    {'type': 'array', 'additionalItems': False},
    {'dependencies': {'a': ['b']}},
    {'prefixItems': [{'type': 'string'}]},                   # 2020-12-only; draft-07 would ignore it
    {'exclusiveMaximum': True, 'maximum': 3},                # draft-04 style boolean
])
def test_draft07_only_semantics_rejected(schema):
    _rejects({'$schema': 'http://json-schema.org/draft-07/schema#', **schema})


@pytest.mark.parametrize('uri', [
    'http://json-schema.org/draft-04/schema#', 'http://json-schema.org/draft-06/schema#',
    'https://json-schema.org/draft/2019-09/schema', 'https://example.test/my-dialect',
    'http://json-schema.org/draft-07/schema##', 'https://json-schema.org/draft/2020-12/schema#x',
])
def test_other_dialects_rejected(uri):
    _rejects({'$schema': uri, 'type': 'string'}, 'dialect')


def test_dialect_value_must_be_a_string_and_consistent():
    _rejects({'$schema': ['https://json-schema.org/draft/2020-12/schema']}, 'dialect')
    _rejects({'properties': {'a': {'$schema': 'http://json-schema.org/draft-07/schema#'}}}, 'dialect')
    assert compile_input_schema({'$schema': 'https://json-schema.org/draft/2020-12/schema',
                                 'prefixItems': [{'const': 1}]})


# ---------------------------------------------------------------- end to end
def test_realistic_mcp_tool_pins_and_enforces():
    tool = {'name': 'notion_update', 'description': 'Update page', 'inputSchema': {
        '$schema': 'https://json-schema.org/draft/2020-12/schema',
        '$defs': {'PageId': {'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
                  'Color': {'enum': ['red', 'blue']}},
        'type': 'object', 'additionalProperties': False, 'required': ['page_id'],
        'properties': {'page_id': {'$ref': '#/$defs/PageId', 'x-mcp-header': 'Page'},
                       'color': {'$ref': '#/$defs/Color'},
                       'due': {'type': 'string', 'format': 'date'}}}}
    lock = SchemaLock({tool['name']: compute_hash(tool)})
    assert lock.check(tool).ok
    good = {'page_id': 'a' * 32, 'color': 'red', 'due': '2026-01-01'}
    assert lock.check_arguments('notion_update', good).ok
    assert not lock.check_arguments('notion_update', {**good, 'page_id': 'A' * 32}).ok
    assert not lock.check_arguments('notion_update', {**good, 'page_id': 'a' * 32 + '\n'}).ok
    assert not lock.check_arguments('notion_update', {**good, 'color': 'green'}).ok
    drifted = copy.deepcopy(tool)
    drifted['inputSchema']['$defs']['PageId']['pattern'] = '^.*$'
    assert not lock.check(drifted).ok  # editing a definition is schema drift
