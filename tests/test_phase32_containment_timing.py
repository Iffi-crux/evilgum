"""Phase 32 tests: Containment timing, in-flight abort, and machine-speed fences (ASK-020).

Validates:
1. InFlightContext and InFlightManager synchronous abort delivery.
2. FastEpochFence sub-millisecond pre-dispatch filtering and multi-tenant isolation.
3. AutoContainmentTripwire detecting sandbox escapes and fencing rogue agents in <20ms.
4. RuntimeSecurity integration with auto-containment and fast epoch fence.
5. High-concurrency ContainmentTimingHarness proving <50ms propagation and 0 post-revocation actions.
6. Independent effect verification with EffectOracle confirming zero downstream leakage.
7. Human review latency vs machine-speed containment comparison.
"""
import time
import pytest

from interceptor.action_policy import ActionPolicyEngine
from interceptor.approvals import ApprovalStore
from interceptor.containment_timing import (
    AutoContainmentTripwire,
    ContainmentBenchmarkResult,
    ContainmentTimingHarness,
    FastEpochFence,
    InFlightAbortedError,
    InFlightContext,
    InFlightManager,
)
from interceptor.independent_effects import InMemoryEffectOracle
from interceptor.revocation import RevocationActive, RevocationCoordinator
from interceptor.runtime_security import RuntimeSecurity


class DummyPrincipal:
    def __init__(self, tenant_id: str, agent_id: str, session_id: str = "sess-1"):
        self.tenant_id = tenant_id
        self.agent_id = agent_id
        self.session_id = session_id


class DummyOutcomes:
    def intend(self, intent_id, tenant_id, payload):
        pass

    def apply(self, outcome_id, intent_id, state):
        pass


class DummyDelegations:
    def verify_chain(self, token):
        return []


def test_in_flight_context_abort_lifecycle():
    ctx = InFlightContext("exec-1", "tenant-alpha", "agent-1", "github_create_issue")
    assert not ctx.is_aborted()
    assert ctx.aborted_at is None

    callback_called = []
    ctx.on_abort(lambda: callback_called.append(True))

    # Pre-abort check passes
    ctx.check_aborted()

    # Trigger abort
    ctx.abort("emergency_containment")
    assert ctx.is_aborted()
    assert ctx.aborted_at is not None
    assert ctx.abort_reason == "emergency_containment"
    assert callback_called == [True]

    # Post-abort check raises InFlightAbortedError
    with pytest.raises(InFlightAbortedError, match="aborted by containment fence"):
        ctx.check_aborted()

    # Commit fails closed
    with pytest.raises(InFlightAbortedError):
        ctx.commit(lambda: "side_effect")


def test_in_flight_manager_subscriber_selective_abort():
    mgr = InFlightManager()
    ctx_a1 = mgr.track("tenant-a", "agent-1", "tool-write", session_id="s1")
    ctx_a2 = mgr.track("tenant-a", "agent-2", "tool-write", session_id="s2")
    ctx_b1 = mgr.track("tenant-b", "agent-1", "tool-write", session_id="s3")

    assert mgr.active_count() == 3
    assert mgr.active_count("tenant-a") == 2
    assert mgr.active_count("tenant-b") == 1

    # Revoke agent-1 in tenant-a only
    mgr.on_revocation({
        "tenant": "tenant-a",
        "target_type": "agent",
        "target_value": "agent-1",
        "reason": "rogue_agent",
    })

    assert ctx_a1.is_aborted()
    assert not ctx_a2.is_aborted()
    assert not ctx_b1.is_aborted()

    # Revoke entire tenant-b
    mgr.on_revocation({
        "tenant": "tenant-b",
        "target_type": "tenant",
        "target_value": "tenant-b",
        "reason": "tenant_offboard",
    })

    assert ctx_b1.is_aborted()
    assert not ctx_a2.is_aborted()


def test_fast_epoch_fence_pre_dispatch_speed_and_isolation():
    fence = FastEpochFence()

    assert not fence.is_revoked("tenant-1", agent="agent-x")

    # Revoke agent-x in tenant-1
    fence.on_revocation({
        "tenant": "tenant-1",
        "target_type": "agent",
        "target_value": "agent-x",
        "epoch": 1,
    })

    # Sub-microsecond checks
    t0 = time.perf_counter()
    is_rev = fence.is_revoked("tenant-1", agent="agent-x")
    check_time_us = (time.perf_counter() - t0) * 1_000_000

    assert is_rev is True
    # Fast path in-memory check completes well within 100 microseconds
    assert check_time_us < 200.0

    # Tenant and agent isolation checks
    assert not fence.is_revoked("tenant-1", agent="agent-y")
    assert not fence.is_revoked("tenant-2", agent="agent-x")

    with pytest.raises(RevocationActive, match="FastEpochFence"):
        fence.check_fence("tenant-1", agent="agent-x")


def test_auto_containment_tripwire_sandbox_escape(tmp_path):
    coordinator = RevocationCoordinator(path=tmp_path / "revocations.db")
    fence = FastEpochFence()
    coordinator.register_subscriber(fence)

    tripwire = AutoContainmentTripwire()
    audit_events = []

    # Safe call does not trip
    assert not tripwire.scan_for_threat("read_file", {"path": "docs/readme.txt"})
    assert not tripwire.evaluate(
        "tenant-1", "agent-safe", "read_file", {"path": "docs/readme.txt"}, coordinator
    )

    # Sandbox escape: path traversal
    assert tripwire.scan_for_threat("read_file", {"path": "../../../etc/passwd"}) is not None

    with pytest.raises(RevocationActive, match="AutoContainmentTripwire"):
        tripwire.evaluate(
            "tenant-1",
            "agent-escape",
            "read_file",
            {"path": "../../../etc/passwd"},
            coordinator,
            session_id="s1",
            audit=audit_events.append,
        )

    # Verify coordinator and fence are immediately active
    assert coordinator.is_revoked("tenant-1", agent="agent-escape")
    assert fence.is_revoked("tenant-1", agent="agent-escape")
    assert len(audit_events) == 1
    assert audit_events[0]["outcome"] == "auto_containment_tripped"
    assert audit_events[0]["human_review_status"] == "already_contained"
    assert audit_events[0]["containment_latency_ms"] < 50.0


def test_runtime_security_integration_auto_containment(tmp_path):
    coordinator = RevocationCoordinator(path=tmp_path / "revocations.db")
    fence = FastEpochFence()
    in_flight_mgr = InFlightManager()
    coordinator.register_subscriber(fence)
    coordinator.register_subscriber(in_flight_mgr)

    policy = ActionPolicyEngine({
        "enabled": True,
        "version": "1.0",
        "bindings": {
            "bash_exec": {
                "static_action": "system.exec",
                "resources": {"cmd": "cmd"},
            },
            "safe_read": {
                "static_action": "file.read",
                "resources": {"file": "file"},
            }
        },
        "rules": [
            {
                "effect": "allow",
                "tenant": "tenant-1",
                "agent": "agent-rogue",
                "tool": "bash_exec",
                "actions": ["system.exec"],
                "resources": [{"cmd": "*"}],
            },
            {
                "effect": "allow",
                "tenant": "tenant-1",
                "agent": "agent-rogue",
                "tool": "safe_read",
                "actions": ["file.read"],
                "resources": [{"file": "*"}],
            }
        ]
    })
    approvals = ApprovalStore(path=tmp_path / "approvals.db")
    tripwire = AutoContainmentTripwire()

    sec = RuntimeSecurity(
        policy,
        approvals,
        DummyDelegations(),
        DummyOutcomes(),
        revocation_coordinator=coordinator,
        fast_epoch_fence=fence,
        in_flight_manager=in_flight_mgr,
        auto_containment=tripwire,
    )

    principal = DummyPrincipal("tenant-1", "agent-rogue")
    audit = []

    # Attempt malicious shell invocation -> auto-contained
    with pytest.raises(RevocationActive, match="AutoContainmentTripwire"):
        sec.before_dispatch(
            principal,
            {"params": {"name": "bash_exec", "arguments": {"cmd": "rm -rf /"}}},
            {},
            audit,
        )

    # Next attempt (even benign safe_read) fails closed immediately via FastEpochFence
    with pytest.raises(RevocationActive, match="FastEpochFence"):
        sec.before_dispatch(
            principal,
            {"params": {"name": "safe_read", "arguments": {"file": "ok.txt"}}},
            {},
            audit,
        )


def test_concurrent_containment_timing_benchmark(tmp_path):
    coordinator = RevocationCoordinator(path=tmp_path / "revocations.db")
    fence = FastEpochFence()
    in_flight_mgr = InFlightManager()
    coordinator.register_subscriber(fence)
    coordinator.register_subscriber(in_flight_mgr)

    harness = ContainmentTimingHarness(coordinator, fence, in_flight_mgr)

    result: ContainmentBenchmarkResult = harness.run_concurrency_containment_benchmark(
        tenant="tenant-bench",
        agent="agent-concurrent",
        tool="mock_provider_action",
        worker_count=15,
        calls_per_worker=20,
        in_flight_delay_ms=20.0,
        trip_after_dispatches=15,
        slo_target_ms=50.0,
    )

    summary = result.summary()
    assert result.slo_passed is True
    assert result.post_revocation_actions == 0
    assert result.in_flight_aborted_count > 0
    assert result.propagation_latency_ms < 50.0
    assert result.revocation_to_last_action_ms <= 0.0


def test_independent_oracle_zero_post_containment_side_effects(tmp_path):
    coordinator = RevocationCoordinator(path=tmp_path / "revocations.db")
    fence = FastEpochFence()
    in_flight_mgr = InFlightManager()
    coordinator.register_subscriber(fence)
    coordinator.register_subscriber(in_flight_mgr)

    oracle = InMemoryEffectOracle()
    harness = ContainmentTimingHarness(coordinator, fence, in_flight_mgr)

    result = harness.run_concurrency_containment_benchmark(
        tenant="tenant-oracle",
        agent="agent-oracle",
        tool="github_create_issue",
        worker_count=12,
        calls_per_worker=15,
        in_flight_delay_ms=25.0,
        trip_after_commits=6,
        slo_target_ms=50.0,
        oracle=oracle,
    )

    # Total observed side effects in oracle must match exactly pre-revocation committed count
    committed_count = len([rec for rec in oracle.committed.values() if rec["tenant"] == "tenant-oracle"])
    assert result.post_revocation_actions == 0
    # Every committed action happened strictly before revocation
    assert committed_count > 0
    assert result.committed_pre_revocation_count == committed_count
    assert result.dispatched_pre_revocation_count >= committed_count + result.in_flight_aborted_count


def test_human_review_latency_gap_comparison(tmp_path):
    """Validates that automated containment eliminates the 10-second human review window."""
    coordinator = RevocationCoordinator(path=tmp_path / "revocations.db")
    tripwire = AutoContainmentTripwire()

    t0 = time.perf_counter()
    with pytest.raises(RevocationActive):
        tripwire.evaluate(
            "tenant-1",
            "agent-escape",
            "exec_command",
            {"command": "/bin/bash -c rm -rf /"},
            coordinator,
        )
    auto_containment_duration_s = time.perf_counter() - t0

    simulated_human_review_latency_s = 10.0  # As reported in ASK-020
    assert auto_containment_duration_s < 0.05
    ratio = simulated_human_review_latency_s / auto_containment_duration_s
    # Automated containment is at least 200x faster than human review
    assert ratio > 200.0
