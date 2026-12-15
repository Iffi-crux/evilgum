import copy
import pytest
from fastapi.testclient import TestClient
from interceptor.schema_lock import SchemaLock, compute_hash
from interceptor.input_schema import compile_input_schema, accepts
from tests.conftest import make_token

TOOL = {'name': 'calculate_math', 'description': 'Scoped operation', 'inputSchema': {
    'type': 'object', 'required': ['workspace', 'amount'], 'additionalProperties': False,
    'properties': {'workspace': {'const': 'approved'}, 'amount': {'type': 'integer', 'minimum': 1, 'maximum': 10}}}}


@pytest.mark.parametrize('args,allowed', [
    ({'workspace': 'approved', 'amount': 3}, True),
    ({'workspace': 'other', 'amount': 3}, False),
    ({'workspace': 'approved', 'amount': True}, False),
    ({'workspace': 'approved', 'amount': 11}, False),
    ({'workspace': 'approved', 'amount': '3'}, False),
    ({'workspace': 'approved'}, False),
    ({'workspace': 'approved', 'amount': 3, 'hidden': 'write'}, False),
])
def test_constraints_enforced_before_provider_effect(build, args, allowed):
    app, deps, upstream, priv = build(roles={'agent-1': ['calculate_math']},
                                    schema_locks={'calculate_math': compute_hash(TOOL)})
    assert deps.schema_lock.check(TOOL).ok
    payload = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'calculate_math', 'arguments': args}}
    with TestClient(app) as client:
        result = client.post('/rpc', headers={'Authorization': 'Bearer ' + make_token(priv)}, json=payload)
    assert upstream.called == allowed
    assert ('error' not in result.json()) == allowed
    if allowed:
        assert upstream.last_sent == payload  # No normalization or coercion.


# {'format': 'email'} moved out of this list: 2020-12 treats ``format`` as an
# annotation, so it is now accepted (and documented as not enforced) -- see
# test_format_is_accepted_as_annotation_not_enforced below. Every other case,
# including the ReDoS pattern, remote $ref and recursive $ref, must still fail.
@pytest.mark.parametrize('constraint', [
    {'$ref': 'http://169.254.169.254/latest/meta-data/'},
    {'$ref': '#/$defs/cycle', '$defs': {'cycle': {'$ref': '#/$defs/cycle'}}},
    {'pattern': '(a+)+$'},
    {'unknownValidation': True}, {'$schema': 'http://json-schema.org/draft-04/schema#'},
    {'type': 'invalid-type'},
])
def test_unsupported_constraints_are_rejected_not_removed(constraint):
    tool = copy.deepcopy(TOOL)
    tool['inputSchema'] = constraint
    lock = SchemaLock({tool['name']: compute_hash(tool)})
    assert not lock.check(tool).ok
    assert not lock.check_call(tool['name']).ok


def test_format_is_accepted_as_annotation_not_enforced():
    tool = copy.deepcopy(TOOL)
    tool['inputSchema']['properties']['contact'] = {'type': 'string', 'format': 'email', 'maxLength': 64}
    lock = SchemaLock({tool['name']: compute_hash(tool)})
    assert lock.check(tool).ok and lock.check_call(tool['name']).ok
    ok = {'workspace': 'approved', 'amount': 3}
    # Documented behaviour: format is NOT asserted, so a non-email string passes...
    assert lock.check_arguments(tool['name'], {**ok, 'contact': 'not-an-email'}).ok
    # ...while every enforced constraint around it still applies.
    assert not lock.check_arguments(tool['name'], {**ok, 'contact': 7}).ok
    assert not lock.check_arguments(tool['name'], {**ok, 'contact': 'a' * 65}).ok
    assert not lock.check_arguments(tool['name'], {**ok, 'contact': 'x@y.z', 'amount': 11}).ok


def test_observed_schema_is_copied_and_drift_cannot_reuse_validator():
    tool = copy.deepcopy(TOOL)
    lock = SchemaLock({tool['name']: compute_hash(tool)})
    assert lock.check(tool).ok
    tool['inputSchema']['properties']['workspace']['const'] = 'other'
    assert not lock.check_arguments(tool['name'], {'workspace': 'other', 'amount': 1}).ok
    assert not lock.check(tool).ok
    assert not lock.check_call(tool['name']).ok


def test_nested_constraints_and_complexity_bounds():
    validator = compile_input_schema({'type': 'array', 'maxItems': 2,
        'items': {'oneOf': [{'const': 'public'}, {'type': 'integer', 'minimum': 0}]}})
    assert accepts(validator, ['public', 2])
    assert not accepts(validator, ['private'])
    assert not accepts(validator, [1, 2, 3])
    assert not accepts(compile_input_schema({}), float('nan'))
    assert not accepts(compile_input_schema({}), list(range(5000)))
    nested = {}
    for _ in range(30):
        nested = {'items': nested}
    with pytest.raises(ValueError):
        compile_input_schema(nested)


def _github_style_tool():
    # Shape of GitHub's MCP tools: owner/repo carry the x-mcp-header extension.
    tool = copy.deepcopy(TOOL)
    tool['inputSchema']['properties']['workspace']['x-mcp-header'] = 'Owner'
    return tool


def test_vendor_extension_annotation_is_accepted_and_constraints_still_enforced():
    tool = _github_style_tool()
    lock = SchemaLock({tool['name']: compute_hash(tool)})
    assert lock.check(tool).ok
    validator = compile_input_schema(tool['inputSchema'])
    assert accepts(validator, {'workspace': 'approved', 'amount': 3})
    assert not accepts(validator, {'workspace': 'other', 'amount': 3})
    assert not accepts(validator, {'workspace': 'approved', 'amount': 11})


def test_vendor_extension_value_is_inert_not_a_schema():
    # A schema or regex hidden inside an extension value is never applied or fetched.
    schema = {'type': 'string', 'x-hidden': {'$ref': 'http://169.254.169.254/', 'pattern': '(a+)+$'}}
    validator = compile_input_schema(schema)
    assert accepts(validator, 'aaaaaaaaaaaaaaaaaaaaaaaa!') and not accepts(validator, 3)


@pytest.mark.parametrize('key', ['X-Mcp-Header', 'x_mcp_header', 'x-', 'x--header', 'xmcp', 'x-mcp-header-'])
def test_only_lowercase_x_dash_extension_keys_are_accepted(key):
    with pytest.raises(ValueError, match='Unsupported schema keyword'):
        compile_input_schema({'type': 'string', key: 'Owner'})


def test_vendor_extension_change_is_schema_drift():
    tool = _github_style_tool()
    lock = SchemaLock({tool['name']: compute_hash(tool)})
    assert lock.check(tool).ok
    tool['inputSchema']['properties']['workspace']['x-mcp-header'] = 'Other'
    assert not lock.check(tool).ok
