"""EG-01/02: one strict policy validator, and durable atomic policy publication."""
import json
import os

import pytest

from interceptor import policy_store
from interceptor.action_policy import (ActionPolicyEngine, ActionPolicyError, EDITABLE_POLICY_FIELDS, POLICY_FIELDS,
                                       referenced_tools, validate_document)

BASE = {'enabled': True, 'version': 'v1', 'bindings': {'t': {'static_action': 'call', 'resources': {'tool': '=t'}}},
        'rules': [{'effect': 'allow', 'tenant': 'a', 'agent': '*', 'tool': 't', 'actions': ['call'],
                   'resources': [{'tool': 't'}]}]}


def test_unknown_top_level_field_is_refused_everywhere(tmp_path):
    bad = dict(BASE, containmnet={'mark_untrusted_output': True})
    for build in (lambda: ActionPolicyEngine(bad), lambda: validate_document(bad)):
        with pytest.raises(ActionPolicyError, match='unknown field'):
            build()
    path = tmp_path / 'p.json'; path.write_text(json.dumps(bad))
    with pytest.raises(ActionPolicyError, match='unknown field'):
        ActionPolicyEngine.load(path)


def test_every_known_field_round_trips_through_document():
    full = dict(BASE, waf_exemptions={'t': ['sql']}, containment={'mark_untrusted_output': True})
    engine = validate_document(full, editable=True)
    assert engine.document() == full
    assert set(full) <= EDITABLE_POLICY_FIELDS <= POLICY_FIELDS


def test_acceptance_tests_are_for_signed_policies_only():
    document = dict(BASE, acceptance_tests=[])
    validate_document(document)                 # file and signed loads
    with pytest.raises(ActionPolicyError, match='unknown field'):
        validate_document(document, editable=True)


def test_referenced_tools_cover_bindings_waf_and_containment():
    engine = validate_document(dict(BASE, waf_exemptions={'w': ['sql']}, containment={
        'trusted_output_tools': ['x'], 'destinations': {'mail': {'arguments': ['to'], 'allow': ['*@a.co']}},
        'private_sources': ['inbox']}))
    assert referenced_tools(engine) == {'t', 'w', 'x', 'mail', 'inbox'}


@pytest.mark.parametrize('point', policy_store.FAULT_POINTS)
def test_publish_failure_at_each_step_keeps_the_old_file(tmp_path, monkeypatch, point):
    path = tmp_path / 'policy.json'
    path.write_bytes(b'old')

    def fault(where):
        if where == point:
            raise OSError('injected')
    monkeypatch.setattr(policy_store, '_fault', fault)
    with pytest.raises(policy_store.PolicyStoreError):
        policy_store.publish(path, b'new')
    assert path.read_bytes() == b'old'
    assert not (tmp_path / '.policy.json.new').exists()


def test_publish_replaces_and_keeps_a_verified_previous_copy(tmp_path):
    path = tmp_path / 'policy.json'
    path.write_bytes(b'old')
    policy_store.publish(path, b'new')
    assert path.read_bytes() == b'new'
    assert (tmp_path / 'policy.json.previous').read_bytes() == b'old'
    assert oct(path.stat().st_mode & 0o777) == '0o600' or os.name == 'nt'


def test_sync_failure_with_failed_restore_reports_uncertain_with_new_policy_in_place(tmp_path, monkeypatch):
    path = tmp_path / 'policy.json'
    path.write_bytes(b'old')

    def fault(where):
        if where == 'sync':
            raise OSError('injected')
    monkeypatch.setattr(policy_store, '_fault', fault)

    real = policy_store._write_durably

    def restore_fails(target, data, mode=0o600):
        if target == path:
            raise OSError('disk gone')
        return real(target, data, mode)
    monkeypatch.setattr(policy_store, '_write_durably', restore_fails)
    with pytest.raises(policy_store.PolicyStoreUncertain):
        policy_store.publish(path, b'new')
    assert path.read_bytes() == b'new'      # complete new policy, never a partial or missing file
