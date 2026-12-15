"""Phase 30 tests: shadow agent discovery and unmanaged activity inventory (ASK-012).

Compares independent provider audit events against gateway inventory, identity
lifecycle, and coverage records to detect shadow agents, unmediated bypasses,
and untracked tools.
"""
from __future__ import annotations

import json
import pytest
from types import SimpleNamespace

from interceptor.action_policy import ActionPolicyEngine
from interceptor.identity_registry import IdentityRegistry
from interceptor.coverage import GatewayAttestor, CoverageLedger
from interceptor.shadow_inventory import (
    ShadowAgentDetector,
    FINDING_SHADOW_AGENT,
    FINDING_UNMEDIATED_BYPASS,
    FINDING_UNTRACKED_TOOL,
)


@pytest.fixture
def env(tmp_path):
    identities = IdentityRegistry(tmp_path / "identities.db")
    identities.reinstate("acme", "registered-agent")

    attestor = GatewayAttestor(b"k" * 32)
    coverage = CoverageLedger(attestor, path=tmp_path / "coverage.db")

    policy = ActionPolicyEngine({
        "enabled": True,
        "version": "v1",
        "bindings": {
            "approved_tool": {"static_action": "item.read", "resources": {"r": "r"}},
        },
        "rules": [
            {"effect": "allow", "tenant": "acme", "agent": "registered-agent", "tool": "approved_tool", "actions": ["item.read"], "resources": [{"r": "*"}]}
        ],
    })

    audit_events = []
    clock_val = [1000]

    detector = ShadowAgentDetector(
        path=tmp_path / "shadow.db",
        identity_registry=identities,
        coverage_ledger=coverage,
        action_policy=policy,
        audit=lambda ev: audit_events.append(ev),
        clock=lambda: clock_val[0],
    )

    return SimpleNamespace(
        detector=detector,
        identities=identities,
        coverage=coverage,
        attestor=attestor,
        policy=policy,
        audit=audit_events,
        tmp_path=tmp_path,
        clock=clock_val,
    )


def test_shadow_agent_discovery(env):
    """Event from an unknown agent not in IdentityRegistry -> SHADOW_AGENT alert."""
    events = [
        {
            "event_id": "ext-1",
            "agent": "shadow-bot-99",
            "tool": "approved_tool",
            "action": "item.read",
            "timestamp": 1000,
        }
    ]
    report = env.detector.reconcile_provider_events("acme", "github-provider", events)
    assert report["total_events"] == 1
    assert report["shadow_agents_found"] == 1
    assert report["verified_mediated"] == 0

    findings = report["findings"]
    assert len(findings) == 1
    assert findings[0]["finding_type"] == FINDING_SHADOW_AGENT
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["agent"] == "shadow-bot-99"

    # Audit event logged
    assert any(a.get("outcome") == "shadow_agent_alert" and a.get("finding_type") == FINDING_SHADOW_AGENT for a in env.audit)


def test_unmediated_bypass_discovery(env):
    """Known agent invoking provider without mediated intent -> UNMEDIATED_BYPASS alert."""
    events = [
        {
            "event_id": "ext-2",
            "agent": "registered-agent",
            "tool": "approved_tool",
            "action": "item.read",
            "intent_id": None,  # Direct bypass without gateway marker
            "timestamp": 1000,
        }
    ]
    report = env.detector.reconcile_provider_events("acme", "github-provider", events)
    assert report["unmediated_bypasses"] == 1
    assert report["verified_mediated"] == 0

    findings = report["findings"]
    assert findings[0]["finding_type"] == FINDING_UNMEDIATED_BYPASS
    assert findings[0]["severity"] == "CRITICAL"


def test_untracked_tool_discovery(env):
    """Known agent calling an unconfigured tool -> UNTRACKED_TOOL alert."""
    events = [
        {
            "event_id": "ext-3",
            "agent": "registered-agent",
            "tool": "secret_exfiltrator",
            "action": "exfil.run",
            "intent_id": "intent-fake",
            "timestamp": 1000,
        }
    ]
    report = env.detector.reconcile_provider_events("acme", "github-provider", events)
    assert report["untracked_tools"] == 1

    findings = report["findings"]
    assert findings[0]["finding_type"] == FINDING_UNTRACKED_TOOL
    assert findings[0]["severity"] == "WARNING"


def test_verified_mediated_events(env):
    """Legitimate mediated call present in coverage ledger -> VERIFIED_MEDIATED."""
    intent_id = "legit-intent-1"
    # Mark intent used in coverage ledger
    env.coverage.db.execute("INSERT INTO coverage_used VALUES(?)", (intent_id,))

    events = [
        {
            "event_id": "ext-4",
            "agent": "registered-agent",
            "tool": "approved_tool",
            "action": "item.read",
            "intent_id": intent_id,
            "timestamp": 1000,
        }
    ]
    report = env.detector.reconcile_provider_events("acme", "github-provider", events)
    assert report["total_events"] == 1
    assert report["verified_mediated"] == 1
    assert report["shadow_agents_found"] == 0
    assert report["unmediated_bypasses"] == 0
    assert report["untracked_tools"] == 0
    assert len(report["findings"]) == 0


def test_list_alerts_and_tenant_isolation(env):
    """Alerts are strictly partitioned by tenant."""
    ev_a = [{"event_id": "ev-a", "agent": "bot-a", "tool": "approved_tool", "action": "read"}]
    ev_b = [{"event_id": "ev-b", "agent": "bot-b", "tool": "approved_tool", "action": "read"}]

    env.detector.reconcile_provider_events("tenant-a", "github", ev_a)
    env.detector.reconcile_provider_events("tenant-b", "github", ev_b)

    alerts_a = env.detector.list_alerts("tenant-a")
    assert len(alerts_a) == 1
    assert alerts_a[0]["agent"] == "bot-a"

    alerts_b = env.detector.list_alerts("tenant-b")
    assert len(alerts_b) == 1
    assert alerts_b[0]["agent"] == "bot-b"

    # Foreign tenant sees 0
    assert len(env.detector.list_alerts("tenant-c")) == 0


def test_persistence_across_detector_reloads(env):
    """Alerts persist in SQLite across detector re-initialization."""
    ev = [{"event_id": "ev-p", "agent": "ghost-agent", "tool": "t", "action": "a"}]
    env.detector.reconcile_provider_events("acme", "provider-1", ev)

    # Reopen same SQLite path in fresh detector instance
    reopened = ShadowAgentDetector(path=env.detector.path)
    alerts = reopened.list_alerts("acme")
    assert len(alerts) == 1
    assert alerts[0]["agent"] == "ghost-agent"
    assert alerts[0]["finding_type"] == FINDING_SHADOW_AGENT


def test_shadow_detector_validation_and_edge_cases(env):
    """Rejects empty/invalid coordinates and handles empty batches."""
    with pytest.raises(ValueError, match="valid tenant coordinate required"):
        env.detector.reconcile_provider_events("", "provider-1", [])
    with pytest.raises(ValueError, match="valid provider coordinate required"):
        env.detector.reconcile_provider_events("acme", "", [])

    # Empty batch returns zero counts safely
    rep = env.detector.reconcile_provider_events("acme", "github", [])
    assert rep["total_events"] == 0
    assert rep["shadow_agents_found"] == 0
    assert len(rep["findings"]) == 0

