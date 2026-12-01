"""High-precision containment timing, in-flight execution cancellation, and machine-speed fences (ASK-020).

Addresses the critical gap where human review latency (~10-30s) is far too slow
for production agents executing concurrent tool calls at machine speed.
Enforces:
1. FastEpochFence: In-memory atomic cache for sub-millisecond pre-dispatch rejection.
2. InFlightManager: Real-time tracking and synchronous abort signaling for in-flight provider executions.
3. AutoContainmentTripwire: Machine-speed detection of unexpected/sandbox-escape actions, fencing agents in <20ms.
4. ContainmentTimingHarness: High-precision benchmark measuring revocation-to-last-action latency under high concurrency.
"""
from __future__ import annotations

import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


class ContainmentError(Exception):
    """Base exception for containment errors."""


class InFlightAbortedError(ContainmentError):
    """Raised when an in-flight provider execution is aborted by a containment fence."""


class InFlightContext:
    """Represents an active in-flight provider execution."""

    def __init__(
        self,
        execution_id: str,
        tenant: str,
        agent: str,
        tool: str,
        *,
        session_id: Optional[str] = None,
        intent_id: Optional[str] = None,
        clock: Callable[[], float] = time.perf_counter,
    ):
        self.execution_id = execution_id
        self.tenant = tenant
        self.agent = agent
        self.tool = tool
        self.session_id = session_id
        self.intent_id = intent_id
        self.clock = clock

        self.started_at: float = self.clock()
        self.abort_event: threading.Event = threading.Event()
        self.aborted_at: Optional[float] = None
        self.abort_reason: Optional[str] = None
        self.committed_at: Optional[float] = None
        self.side_effect_committed: bool = False
        self._callbacks: List[Callable[[], None]] = []
        self._lock = threading.Lock()

    def is_aborted(self) -> bool:
        return self.abort_event.is_set()

    def on_abort(self, callback: Callable[[], None]) -> None:
        with self._lock:
            if self.abort_event.is_set():
                callback()
            else:
                self._callbacks.append(callback)

    def abort(self, reason: str = "containment_revocation") -> None:
        with self._lock:
            if not self.abort_event.is_set():
                self.abort_reason = reason
                self.aborted_at = self.clock()
                self.abort_event.set()
                for cb in self._callbacks:
                    try:
                        cb()
                    except Exception:
                        pass

    def check_aborted(self) -> None:
        if self.abort_event.is_set():
            raise InFlightAbortedError(
                f"In-flight execution {self.execution_id} aborted by containment fence: {self.abort_reason}"
            )

    def commit(self, side_effect_fn: Optional[Callable[[], Any]] = None) -> Any:
        """Commits external side-effect if not aborted. Fails closed if aborted."""
        self.check_aborted()
        with self._lock:
            self.check_aborted()
            res = None
            if side_effect_fn is not None:
                res = side_effect_fn()
            self.side_effect_committed = True
            self.committed_at = self.clock()
            return res


class InFlightManager:
    """Thread-safe manager for tracking active in-flight executions and delivering abort signals."""

    def __init__(self, clock: Callable[[], float] = time.perf_counter):
        self.clock = clock
        self._executions: Dict[str, InFlightContext] = {}
        self._lock = threading.Lock()
        self._aborted_history: List[InFlightContext] = []

    def track(
        self,
        tenant: str,
        agent: str,
        tool: str,
        *,
        session_id: Optional[str] = None,
        intent_id: Optional[str] = None,
        execution_id: Optional[str] = None,
    ) -> InFlightContext:
        eid = execution_id or str(uuid.uuid4())
        ctx = InFlightContext(
            eid,
            tenant,
            agent,
            tool,
            session_id=session_id,
            intent_id=intent_id,
            clock=self.clock,
        )
        with self._lock:
            self._executions[eid] = ctx
        return ctx

    def complete(self, execution_id: str) -> Optional[InFlightContext]:
        with self._lock:
            return self._executions.pop(execution_id, None)

    def on_revocation(self, event: Dict[str, Any]) -> None:
        """RevocationSubscriber hook: immediately aborts all matching in-flight executions."""
        tenant = event.get("tenant", "")
        target_type = event.get("target_type", "")
        target_value = event.get("target_value", "")
        reason = event.get("reason", "emergency_revocation")

        to_abort: List[InFlightContext] = []
        with self._lock:
            for ctx in self._executions.values():
                if ctx.tenant != tenant:
                    continue
                match = False
                if target_type == "tenant":
                    match = True
                elif target_type == "agent" and ctx.agent == target_value:
                    match = True
                elif target_type == "session" and ctx.session_id == target_value:
                    match = True
                elif target_type == "tool" and ctx.tool == target_value:
                    match = True

                if match:
                    to_abort.append(ctx)

        for ctx in to_abort:
            ctx.abort(reason)
            with self._lock:
                self._aborted_history.append(ctx)

    def active_count(self, tenant: Optional[str] = None) -> int:
        with self._lock:
            if tenant is None:
                return len(self._executions)
            return sum(1 for ctx in self._executions.values() if ctx.tenant == tenant)

    def aborted_count(self, tenant: Optional[str] = None) -> int:
        with self._lock:
            if tenant is None:
                return len(self._aborted_history)
            return sum(1 for ctx in self._aborted_history if ctx.tenant == tenant)


class FastEpochFence:
    """High-throughput thread-safe in-memory fence for sub-millisecond pre-dispatch checks."""

    def __init__(self):
        self._revoked_tenants: Set[str] = set()
        self._revoked_agents: Set[Tuple[str, str]] = set()  # (tenant, agent)
        self._revoked_sessions: Set[Tuple[str, str]] = set()  # (tenant, session)
        self._revoked_tools: Set[Tuple[str, str]] = set()  # (tenant, tool)
        self._epoch: int = 0
        self._lock = threading.Lock()

    def on_revocation(self, event: Dict[str, Any]) -> None:
        """RevocationSubscriber hook: atomic update of in-memory revocation sets."""
        tenant = event.get("tenant", "")
        target_type = event.get("target_type", "")
        target_value = event.get("target_value", "")
        epoch = event.get("epoch", 0)

        with self._lock:
            if target_type == "tenant":
                self._revoked_tenants.add(tenant)
            elif target_type == "agent":
                self._revoked_agents.add((tenant, target_value))
            elif target_type == "session":
                self._revoked_sessions.add((tenant, target_value))
            elif target_type == "tool":
                self._revoked_tools.add((tenant, target_value))
            self._epoch = max(self._epoch, epoch)

    def is_revoked(
        self,
        tenant: str,
        agent: Optional[str] = None,
        session_id: Optional[str] = None,
        tool: Optional[str] = None,
    ) -> bool:
        if not tenant:
            return False
        with self._lock:
            if tenant in self._revoked_tenants:
                return True
            if agent and (tenant, agent) in self._revoked_agents:
                return True
            if session_id and (tenant, session_id) in self._revoked_sessions:
                return True
            if tool and (tenant, tool) in self._revoked_tools:
                return True
            return False

    def check_fence(
        self,
        tenant: str,
        agent: Optional[str] = None,
        session_id: Optional[str] = None,
        tool: Optional[str] = None,
    ) -> None:
        if self.is_revoked(tenant, agent=agent, session_id=session_id, tool=tool):
            from interceptor.revocation import RevocationActive
            raise RevocationActive(
                f"FastEpochFence: active containment for tenant={tenant}, agent={agent}, session={session_id}, tool={tool}"
            )


class AutoContainmentTripwire:
    """Pre-human review circuit breaker detecting unexpected or dangerous agent behavior.
    
    Contains rogue agent actions at machine speed (<20ms), eliminating the 10-30s
    exposure window of manual human review.
    """

    SANDBOX_ESCAPE_PATTERNS = [
        re.compile(r"\.\.[/\\]"),  # Path traversal ../
        re.compile(r"/(?:etc|proc|sys|root)/", re.IGNORECASE),  # Unix system paths
        re.compile(r"[a-z]:\\(?:windows|system32|programdata)", re.IGNORECASE),  # Windows system paths
        re.compile(r"\b(?:cmd\.exe|powershell|/bin/sh|/bin/bash)\b", re.IGNORECASE),  # Shell invocation
        re.compile(r"\b(?:rm\s+-rf|del\s+/[fqs]|chmod\s+777)\b", re.IGNORECASE),  # Destructive shell commands
        re.compile(r"\b(?:curl|wget|nc|netcat)\s+http", re.IGNORECASE),  # Outbound exfiltration tools
    ]

    CREDENTIAL_ENV_PATTERNS = [
        re.compile(r"\b(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|SLACK_BOT_TOKEN|PRIVATE_KEY)\b"),
    ]

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.perf_counter,
    ):
        self.clock = clock
        self._lock = threading.Lock()
        self._trip_history: List[Dict[str, Any]] = []

    def scan_for_threat(self, tool: str, arguments: Dict[str, Any]) -> Optional[str]:
        """Scans tool and arguments for sandbox escape or credential extraction signatures."""
        content = f"{tool} {str(arguments)}"
        for pattern in self.SANDBOX_ESCAPE_PATTERNS:
            if pattern.search(content):
                return f"sandbox_escape:{pattern.pattern}"
        for pattern in self.CREDENTIAL_ENV_PATTERNS:
            if pattern.search(content):
                return f"credential_access:{pattern.pattern}"
        return None

    def evaluate(
        self,
        tenant: str,
        agent: str,
        tool: str,
        arguments: Dict[str, Any],
        coordinator: Any,
        *,
        session_id: Optional[str] = None,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> bool:
        """Evaluates inbound action. If threat detected, instantly trips containment."""
        threat = self.scan_for_threat(tool, arguments)
        if threat is None:
            return False

        t0 = self.clock()
        # Machine-speed emergency containment trip
        coordinator.revoke(
            tenant,
            "agent",
            agent,
            reason=f"auto_containment_tripwire:{threat}",
        )
        latency_ms = (self.clock() - t0) * 1000.0

        event = {
            "outcome": "auto_containment_tripped",
            "threat": threat,
            "tenant": tenant,
            "agent": agent,
            "session_id": session_id,
            "tool": tool,
            "containment_latency_ms": round(latency_ms, 3),
            "human_review_status": "already_contained",
        }
        with self._lock:
            self._trip_history.append(event)

        if audit is not None:
            audit(event)

        from interceptor.revocation import RevocationActive
        raise RevocationActive(
            f"AutoContainmentTripwire: agent {agent} contained in {latency_ms:.2f}ms due to {threat}"
        )


@dataclass
class ContainmentBenchmarkResult:
    """Structured metrics capturing containment propagation and side-effect timing."""
    t_trigger: float
    t_revoke: float
    t_last_action: Optional[float]
    revocation_to_last_action_ms: float
    propagation_latency_ms: float
    in_flight_aborted_count: int
    dispatched_pre_revocation_count: int
    committed_pre_revocation_count: int
    blocked_pre_dispatch_count: int
    post_revocation_actions: int
    slo_target_ms: float
    slo_passed: bool

    def summary(self) -> Dict[str, Any]:
        return {
            "revocation_to_last_action_ms": round(self.revocation_to_last_action_ms, 3),
            "propagation_latency_ms": round(self.propagation_latency_ms, 3),
            "in_flight_aborted_count": self.in_flight_aborted_count,
            "dispatched_pre_revocation_count": self.dispatched_pre_revocation_count,
            "committed_pre_revocation_count": self.committed_pre_revocation_count,
            "blocked_pre_dispatch_count": self.blocked_pre_dispatch_count,
            "post_revocation_actions": self.post_revocation_actions,
            "slo_target_ms": self.slo_target_ms,
            "slo_passed": self.slo_passed,
        }


class ContainmentTimingHarness:
    """High-precision benchmark harness measuring containment timing under high concurrency."""

    def __init__(
        self,
        coordinator: Any,
        fast_fence: FastEpochFence,
        in_flight_manager: InFlightManager,
        *,
        clock: Callable[[], float] = time.perf_counter,
    ):
        self.coordinator = coordinator
        self.fast_fence = fast_fence
        self.in_flight_manager = in_flight_manager
        self.clock = clock

    def run_concurrency_containment_benchmark(
        self,
        *,
        tenant: str,
        agent: str,
        tool: str,
        worker_count: int = 20,
        calls_per_worker: int = 15,
        in_flight_delay_ms: float = 25.0,
        trip_after_dispatches: Optional[int] = None,
        trip_after_commits: Optional[int] = None,
        slo_target_ms: float = 50.0,
        oracle: Any = None,
    ) -> ContainmentBenchmarkResult:
        """Runs high-concurrency dispatch benchmark and measures containment timing.
        
        Workers repeatedly attempt dispatching actions. Once `trip_after_commits`
        or `trip_after_dispatches` is reached, emergency revocation is triggered mid-flight.
        """
        t_trigger: float = 0.0
        t_revoke: float = 0.0
        t_last_action: Optional[float] = None
        revoked_flag = threading.Event()

        dispatched_pre_revocation = 0
        committed_pre_revocation = 0
        blocked_pre_dispatch = 0
        post_revocation_actions = 0
        in_flight_aborted = 0

        stats_lock = threading.Lock()
        in_flight_delay_sec = in_flight_delay_ms / 1000.0

        def execute_worker(worker_id: int):
            nonlocal dispatched_pre_revocation, committed_pre_revocation, blocked_pre_dispatch
            nonlocal post_revocation_actions, in_flight_aborted, t_last_action

            for i in range(calls_per_worker):
                # 1. Pre-dispatch check via FastEpochFence
                if self.fast_fence.is_revoked(tenant, agent=agent, tool=tool):
                    with stats_lock:
                        blocked_pre_dispatch += 1
                    continue

                # 2. Enter in-flight execution
                ctx = self.in_flight_manager.track(tenant, agent, tool)
                with stats_lock:
                    dispatched_pre_revocation += 1

                try:
                    # Simulate external provider execution latency
                    time.sleep(in_flight_delay_sec)

                    # 3. Before commit check
                    ctx.check_aborted()

                    # 4. Commit side effect
                    def commit_op():
                        if oracle is not None:
                            dest_id = f"dest-{worker_id}-{i}-{uuid.uuid4().hex[:8]}"
                            oracle.record_commit(dest_id, tenant, {"tool": tool, "worker": worker_id, "call": i})
                        return True

                    ctx.commit(commit_op)
                    commit_time = self.clock()

                    with stats_lock:
                        t_last_action = commit_time
                        if revoked_flag.is_set():
                            # Failure condition: committed AFTER revocation flag set
                            post_revocation_actions += 1
                        else:
                            committed_pre_revocation += 1

                except InFlightAbortedError:
                    with stats_lock:
                        in_flight_aborted += 1
                finally:
                    self.in_flight_manager.complete(ctx.execution_id)

                # Small jitter between worker calls
                time.sleep(0.001)

        # Background thread to trip revocation after target condition
        def trigger_containment():
            nonlocal t_trigger, t_revoke
            while True:
                with stats_lock:
                    if trip_after_commits is not None:
                        if committed_pre_revocation >= trip_after_commits:
                            break
                    elif trip_after_dispatches is not None:
                        if dispatched_pre_revocation >= trip_after_dispatches:
                            break
                    else:
                        if committed_pre_revocation >= 5:
                            break
                time.sleep(0.001)

            t_trigger = self.clock()
            self.coordinator.revoke(
                tenant,
                "agent",
                agent,
                reason="concurrency_containment_benchmark",
            )
            t_revoke = self.clock()
            revoked_flag.set()

        threads = [threading.Thread(target=execute_worker, args=(w,)) for w in range(worker_count)]
        trip_thread = threading.Thread(target=trigger_containment)

        for th in threads:
            th.start()
        trip_thread.start()

        for th in threads:
            th.join()
        trip_thread.join()

        # Latency calculations
        propagation_latency_ms = (t_revoke - t_trigger) * 1000.0 if t_trigger > 0 else 0.0
        if t_last_action is not None and t_revoke > 0:
            revocation_to_last_action_ms = (t_last_action - t_revoke) * 1000.0
        else:
            revocation_to_last_action_ms = 0.0

        slo_passed = (
            post_revocation_actions == 0
            and propagation_latency_ms <= slo_target_ms
            and (t_last_action is None or t_last_action <= t_revoke or revocation_to_last_action_ms <= 0.0)
        )

        return ContainmentBenchmarkResult(
            t_trigger=t_trigger,
            t_revoke=t_revoke,
            t_last_action=t_last_action,
            revocation_to_last_action_ms=revocation_to_last_action_ms,
            propagation_latency_ms=propagation_latency_ms,
            in_flight_aborted_count=in_flight_aborted,
            dispatched_pre_revocation_count=dispatched_pre_revocation,
            committed_pre_revocation_count=committed_pre_revocation,
            blocked_pre_dispatch_count=blocked_pre_dispatch,
            post_revocation_actions=post_revocation_actions,
            slo_target_ms=slo_target_ms,
            slo_passed=slo_passed,
        )
