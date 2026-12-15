"""Rolling inventory retention: a full tenant keeps working instead of failing closed."""
from types import SimpleNamespace

import pytest

from interceptor.inventory import InventoryStore, configured_inventory

P = SimpleNamespace(tenant_id='ws', agent_id='agent-1', session_id='sess-1')


def record(store, n, tool='t'):
    for _ in range(n):
        event = store.begin(P, method='tools/call', tool=tool, action='call', policy_version='v1', provider='p', mode='enforce')
        store.dispatch(event); store.complete(event, dispatched=True, failed=False)


def test_rolling_keeps_newest_events_and_full_entity_counts(tmp_path):
    store = InventoryStore(tmp_path / 'inventory.db', max_events=5, rolling=True)
    record(store, 12)
    events = store.query('ws', 'events', limit=200)
    assert [e['seq'] for e in events['items']] == [8, 9, 10, 11, 12]
    assert events['observations_retained'] == 12
    tools = store.query('ws', 'tools')['items']
    assert tools == [{'name': 't', 'first_seq': 1, 'last_seq': 12, 'observations': 12}]


def test_strict_capacity_still_refuses_when_not_rolling(tmp_path):
    store = InventoryStore(tmp_path / 'inventory.db', max_events=2)
    record(store, 2)
    with pytest.raises(RuntimeError, match='capacity'):
        record(store, 1)


def test_configured_inventory_reads_rolling_and_rejects_bad_values(tmp_path):
    path = tmp_path / 'inventory.db'
    store = configured_inventory({'INVENTORY_REQUIRED': 'true', 'INVENTORY_ROLLING': 'true',
                                  'INVENTORY_MAX_EVENTS_PER_TENANT': '3'}, path)
    assert store.rolling and store.max_events == 3
    with pytest.raises(ValueError):
        configured_inventory({'INVENTORY_REQUIRED': 'true', 'INVENTORY_ROLLING': 'yes'}, path)
    # Activated inventory still cannot be switched off silently.
    with pytest.raises(ValueError):
        configured_inventory({'INVENTORY_REQUIRED': 'false'}, path)
    # A different (older-image) database never sees it.
    assert configured_inventory({}, tmp_path / 'security.db') is None
