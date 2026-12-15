"""Opt-in, fail-closed controls on the real tool-call dispatch boundary.

Credentials are issued by a trusted operator, never by this public endpoint.
Transport acceptance is deliberately not evidence of provider completion.
"""
import uuid
import json
from interceptor.approvals import argument_digest
from interceptor.sensitive_actions import classify_arguments


class _Stops:
    """The stop sources of this runtime, in the shape emergency_stop expects."""

    def __init__(self, runtime):
        self.runtime_security = runtime
        self.revocation_coordinator = None


class RuntimeSecurity:
    def __init__(self, policy, approvals, delegations, outcomes, *, attestor=None, provider=None, receipt_verifier=None,
                 call_graph=None, revocation_coordinator=None, effect_reconciler=None,
                 fast_epoch_fence=None, in_flight_manager=None, auto_containment=None,
                 workflow_approval_guard=None, k8s_guard=None, observability_guard=None):
        if not policy.enabled:
            raise ValueError("runtime security requires enabled action policy")
        self.policy = policy
        self.approvals = approvals
        self.delegations = delegations
        self.outcomes = outcomes
        self.attestor, self.provider = attestor, provider
        self.receipt_verifier = receipt_verifier
        self.call_graph = call_graph
        self.revocation_coordinator = revocation_coordinator
        self.effect_reconciler = effect_reconciler
        self.fast_epoch_fence = fast_epoch_fence
        self.in_flight_manager = in_flight_manager
        self.auto_containment = auto_containment
        self.workflow_approval_guard = workflow_approval_guard
        self.k8s_guard = k8s_guard
        self.observability_guard = observability_guard
        if attestor is not None and not provider:
            raise ValueError("attestation requires explicit provider identity")

    def track_in_flight(self, principal, tool, *, intent_id=None, execution_id=None):
        if self.in_flight_manager is None:
            return None
        session_id = getattr(principal, "session_id", None)
        return self.in_flight_manager.track(
            principal.tenant_id,
            principal.agent_id,
            tool,
            session_id=session_id,
            intent_id=intent_id,
            execution_id=execution_id,
        )

    def reconcile_with_oracle(self, intent_id, *, receipt=None):
        if self.effect_reconciler is None:
            raise ValueError("effect reconciler is not configured")
        return self.effect_reconciler.reconcile_intent(intent_id, receipt=receipt)

    def before_dispatch(self, principal, element, headers, audit):
        params = element["params"]
        tool, arguments = params["name"], params.get("arguments", {})
        from interceptor.bypass_guard import DirectKeyScanner
        DirectKeyScanner.enforce_no_direct_keys(arguments)
        if self.k8s_guard is not None:
            self.k8s_guard.intercept_tool_request(tool, arguments, {"principal": principal, "headers": headers})
        if self.observability_guard is not None:
            from interceptor.observability_budget import ObservabilitySecurityError
            try:
                self.observability_guard.enforce_telemetry_query(principal, tool, arguments)
            except ObservabilitySecurityError as error:
                # A refused telemetry query is a policy denial, not a storage fault.
                raise ValueError("telemetry query denied: " + type(error).__name__) from None
        session_id = getattr(principal, "session_id", None)
        if self.auto_containment is not None and self.revocation_coordinator is not None:
            self.auto_containment.evaluate(
                principal.tenant_id,
                principal.agent_id,
                tool,
                arguments,
                self.revocation_coordinator,
                session_id=session_id,
                audit=audit.append if audit is not None else None,
            )
        if self.fast_epoch_fence is not None:
            self.fast_epoch_fence.check_fence(
                principal.tenant_id, agent=principal.agent_id, session_id=session_id, tool=tool
            )
        elif self.revocation_coordinator is not None:
            self.revocation_coordinator.check_revocation(
                principal.tenant_id, agent=principal.agent_id, session_id=session_id, tool=tool
            )
        decision = self.policy.authorize(principal.tenant_id, principal.agent_id, tool, arguments,
                                         identity=getattr(principal, "identity", None))
        if not decision.allowed:
            raise ValueError("action denied")
        # EG-07: the same stop decision the proxy makes before dispatch (defence in depth).
        from interceptor import emergency_stop
        try:
            stopped = emergency_stop.active_stop(_Stops(self), principal, [tool])
        except emergency_stop.StopUnavailable:
            raise RuntimeError("emergency stop store unavailable") from None
        if stopped is not None:
            raise ValueError("emergency revocation active")
        binding = self.policy.bindings[tool]
        wf_grant_id = None
        if self.workflow_approval_guard is not None:
            wf_grant_id = self.workflow_approval_guard.enforce(
                principal,
                tool,
                decision.action,
                dict(decision.resources),
                arguments,
                headers,
                binding,
                audit_sink=audit.append if audit is not None else None,
            )
        approval_required = binding.get("require_approval", False)
        if "sensitive_data" in binding:
            sensitive_policy = binding["sensitive_data"]
            categories = classify_arguments(arguments, sensitive_policy)
            if categories:
                audit.append({"outcome": "sensitive_action", "tenant": principal.tenant_id,
                              "agent": principal.agent_id, "tool": tool,
                              "categories": categories, "mode": sensitive_policy["mode"]})
                if sensitive_policy["mode"] == "block":
                    raise ValueError("sensitive action blocked by policy")
                approval_required = True
        delegated = None
        delegation_chain = None
        if binding.get("require_delegation", False):
            delegation_chain = self.delegations.verify_chain(
                headers.get("x-evilgum-delegation", ""))
            delegated = delegation_chain[-1]
            if (delegated["tenant"] != principal.tenant_id or
                    delegated["sub"] != principal.agent_id or
                    not delegated.get("session_id") or delegated["session_id"] != principal.session_id or
                    decision.action not in delegated["capabilities"]):
                raise ValueError("delegation does not authorize this principal and action")
            if 'ci_delegation_max_ttl' in binding:
                from interceptor.ci_adapter import ci_delegation_capability
                required=ci_delegation_capability(self.provider,tool,decision.action,arguments)
                limit=binding['ci_delegation_max_ttl']
                if (required not in delegated['capabilities'] or any(
                        hop['exp']-hop['iat']>limit or hop['iat']>int(self.delegations.clock())
                        for hop in delegation_chain)):
                    raise ValueError('CI delegation target or lifetime denied')
        # EG-17: a receipt-required tool is dispatched only when a provider receipt
        # can be verified; otherwise completion could never be proven.
        from interceptor.action_policy import receipt_requirement
        receipt_deadline = receipt_requirement(binding)
        if receipt_deadline is not None and self.receipt_verifier is None:
            raise ValueError("receipt-required tool needs pinned provider receipt keys")
        intent_id = str(uuid.uuid4())
        # Audit must succeed before spending a one-time authorization.
        # Reporting view only (EG-05): field names and opaque references, never values.
        from interceptor.audit_schema import decision_detail
        audit.append({"outcome": "authorized_intent", "intent_id": intent_id,
                      "tenant": principal.tenant_id, "agent": principal.agent_id,
                      "tool": tool, "detail": decision_detail(self.policy, tool, decision,
                                                              principal.tenant_id, audit)})
        coordinates = dict(provider=self.provider, tenant=principal.tenant_id, agent=principal.agent_id,
            tool=tool, action=decision.action, resources=dict(decision.resources),
            resource_digest=argument_digest(dict(decision.resources)), argument_digest=argument_digest(arguments),
            policy_version=decision.policy_version)
        if receipt_deadline is None:
            self.outcomes.intend(intent_id, principal.tenant_id, json.dumps(coordinates, sort_keys=True))
        else:
            self.outcomes.intend(intent_id, principal.tenant_id, json.dumps(coordinates, sort_keys=True),
                                 receipt_deadline_seconds=receipt_deadline)
        approval_id = None
        if approval_required:
            ok, reason, approval_id = self.approvals.consume_with_evidence(headers.get("x-evilgum-approval", ""),
                tenant=principal.tenant_id, agent=principal.agent_id, tool=tool,
                action=decision.action, resources=dict(decision.resources), arguments=arguments)
            if not ok:
                self.outcomes.apply(str(uuid.uuid4()), intent_id, "REJECTED")
                raise ValueError(reason)
        if self.call_graph is not None:
            identity = self.call_graph.append(intent_id, principal.tenant_id, "identity", {
                "agent": principal.agent_id, "session_digest": argument_digest(principal.session_id)})
            policy = self.call_graph.append(intent_id, principal.tenant_id, "policy", {
                "action": decision.action, "policy_version": decision.policy_version,
                "resource_digest": coordinates["resource_digest"], "allowed": True}, [identity])
            parents = [policy]
            if delegated is not None:
                actors = [{
                    "delegation_id": hop["id"],
                    "parent_id": hop.get("parent"),
                    "subject": hop["sub"],
                    "session_digest": argument_digest(hop.get("session_id")),
                    "capability_digest": argument_digest(hop["capabilities"]),
                    "depth": hop["depth"],
                } for hop in delegation_chain]
                parents.append(self.call_graph.append(intent_id, principal.tenant_id, "delegation", {
                    "delegation_id": delegated["id"], "parent_id": delegated.get("parent"),
                    "depth": delegated["depth"], "actor_chain": actors}, [identity]))
            if approval_id is not None:
                parents.append(self.call_graph.append(intent_id, principal.tenant_id, "approval", {
                    "approval_id": approval_id}, [policy]))
            self.call_graph.append(intent_id, principal.tenant_id, "intent", {
                "tool": tool, "action": decision.action, "argument_digest": coordinates["argument_digest"],
                "approval_required": bool(approval_required),
                "delegation_required": bool(binding.get("require_delegation"))}, parents)
        marker = None
        if self.attestor is not None:
            marker = self.attestor.issue(principal.tenant_id, principal.agent_id, tool, decision.action,
                dict(decision.resources), decision.policy_version, provider=self.provider,
                arguments=arguments, intent_id=intent_id)
        return intent_id, marker

    def after_dispatch(self, intent_id, *, failed=False, receipt=None):
        # Timeout can follow a completed side effect. Never automatically retry.
        # EG-17: COMPLETED only from a verified receipt; a provider answer without
        # one is ACCEPTED (not proof); a failure or a rejected receipt is UNKNOWN.
        if receipt is not None and not failed:
            try:
                self.reconcile_receipt(intent_id, receipt)
                return True
            except ValueError:
                self.outcomes.apply(str(uuid.uuid4()), intent_id, "UNKNOWN")
                self._record_outcome(intent_id, "UNKNOWN")
                return False
        state = "UNKNOWN" if failed else "ACCEPTED"
        self.outcomes.apply(str(uuid.uuid4()), intent_id, state)
        self._record_outcome(intent_id, state)
        return True

    def _record_outcome(self, intent_id, state, receipt_payload=None):
        if self.call_graph is None:
            return
        intent = self.outcomes.get(intent_id)
        if intent is None:
            raise ValueError("unknown intent")
        events = self.call_graph._events(intent["tenant"], intent_id)
        intent_event = next((event for event in events if event["kind"] == "intent"), None)
        if intent_event is None:
            raise ValueError("call graph intent is missing")
        parent = intent_event["event_id"]
        if receipt_payload is not None:
            existing = next((event for event in events if event["kind"] == "provider_receipt"
                and event["payload"].get("provider") == receipt_payload["provider"]
                and event["payload"].get("provider_event_id") == receipt_payload["event_id"]), None)
            parent = existing["event_id"] if existing else self.call_graph.append(
                intent_id, intent["tenant"], "provider_receipt", {
                    "provider": receipt_payload["provider"], "provider_event_id": receipt_payload["event_id"],
                    "state": receipt_payload["state"], "receipt_digest": argument_digest(receipt_payload)}, [parent])
        events = self.call_graph._events(intent["tenant"], intent_id)
        if any(event["kind"] == "outcome" and event["parents"] == [parent]
               and event["payload"].get("state") == state for event in events):
            return
        self.call_graph.append(intent_id, intent["tenant"], "outcome", {"state": state}, [parent])

    def reconcile_receipt(self, intent_id, receipt):
        if self.receipt_verifier is None:
            raise ValueError("provider receipt trust is not configured")
        intent = self.outcomes.get(intent_id)
        if intent is None:
            raise ValueError("unknown intent")
        verified = self.receipt_verifier.verify(receipt, intent)
        # Scope IDs by provider; unrelated providers may use the same event ID.
        event_id = argument_digest([verified["provider"], verified["event_id"]])
        status = self.outcomes.apply(event_id, intent_id, verified["state"],
            detail=argument_digest(verified), provider_receipt=receipt)
        if status in {"INVALID_TRANSITION", "ORPHAN", "CONFLICT"}:
            raise ValueError("provider receipt conflicts with stored state")
        self._record_outcome(intent_id, verified["state"], verified)
        return status

    def sanitize_response(self, tool, response, *, principal=None):
        if self.k8s_guard is not None:
            return self.k8s_guard.intercept_tool_response(tool, response, caller_context={"principal": principal})
        return response
