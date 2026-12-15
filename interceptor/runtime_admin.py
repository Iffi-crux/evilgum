"""Tenant-scoped operator API for approvals and containment."""
import json
from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import JSONResponse


def create_runtime_admin(deps):
    router = APIRouter(prefix="/admin/security")

    # EG-07: what each kind of emergency stop refuses (specified in emergency_stop.py).
    principal_wide = ["tools/list", "tools/call", "resources/list", "resources/templates/list", "resources/read",
                      "prompts/list", "prompts/get", "initialize", "ping", "notifications", "server/discover"]
    STOP_COVERAGE = {"tenant": principal_wide, "agent": principal_wide,
                     "tool": ["tools/call (that tool)", "tools/list (hidden)"]}

    def runtime():
        if deps.runtime_security is None or deps.audit is None:
            raise HTTPException(503, "Runtime security and audit must be enabled")
        return deps.runtime_security

    def identities():
        if deps.identity_registry is None or deps.audit is None:
            raise HTTPException(503, "Identity lifecycle and audit must be enabled")
        return deps.identity_registry

    async def body(request, required, optional=()):
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > 32768:
                raise HTTPException(413, "Operator request too large")
        try:
            value = json.loads(raw)
            if not isinstance(value, dict) or not set(required) <= set(value) or set(value) - set(required) - set(optional):
                raise ValueError()
            return value
        except (ValueError, TypeError):
            raise HTTPException(400, "Invalid operator request fields")

    def text(value):
        if not isinstance(value, str) or not value or len(value) > 512:
            raise HTTPException(400, "Expected a nonempty string of at most 512 characters")
        return value

    def audit(principal, operation, target):
        try:
            event = dict(outcome=operation, tenant=principal.tenant_id, agent=principal.agent_id, target=target)
            if getattr(principal, "actor", ""):
                event["actor"] = principal.actor   # the named person behind a portal admin change
            deps.audit.append(event)
        except Exception:
            raise HTTPException(503, "Audit unavailable; no operator mutation performed")

    def reply(value):
        return JSONResponse(value, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    @router.post("/callbacks/receipt")
    async def receipt_callback(request: Request):
        # Trusted operator/relay authentication is supplied by admin_guard.
        # The independently pinned receipt signature is still mandatory.
        service = runtime(); principal = request.state.principal
        data = await body(request, ("intent_id", "receipt"))
        intent_id = text(data["intent_id"])
        receipt = data["receipt"]
        if not isinstance(receipt, str) or not receipt or len(receipt) > 16384:
            raise HTTPException(400, "Invalid receipt")
        if service.receipt_verifier is None:
            raise HTTPException(503, "Receipt trust is not configured")
        try:
            intent = service.outcomes.get(intent_id)
        except Exception:
            raise HTTPException(503, "Outcome storage unavailable")
        if intent is None or intent["tenant"] != principal.tenant_id:
            raise HTTPException(404, "Intent not found")
        try:
            service.receipt_verifier.verify(receipt, intent)
        except ValueError:
            raise HTTPException(400, "Receipt rejected")
        audit(principal, "operator_reconcile_signed_callback", intent_id)
        try:
            status = service.reconcile_receipt(intent_id, receipt)
        except ValueError:
            raise HTTPException(409, "Receipt conflicts with recorded outcome")
        except Exception:
            # A commit may precede an evidence failure. Retry only this receipt,
            # never the provider action; durable event IDs deduplicate delivery.
            raise HTTPException(503, "Reconciliation uncertain; retry receipt only, not the action")
        return reply({"status": status, "intent_id": intent_id})

    @router.get("/outcomes")
    async def provider_outcomes(request: Request):
        # EG-17: this tenant's provider outcomes as distinct states (ACCEPTED: answered,
        # unproven; COMPLETED: verified receipt; UNKNOWN: failed, timed out or overdue).
        # Tool names and states only; no coordinates, resources or receipts.
        import asyncio
        service = runtime(); principal = request.state.principal
        params = request.query_params
        if set(params) - {"limit"} or len(params.multi_items()) != len(params):
            raise HTTPException(400, "Invalid outcome query fields")
        try:
            limit = int(params.get("limit", "25"))
        except ValueError:
            raise HTTPException(400, "limit must be an integer 1..200")
        if not 1 <= limit <= 200:
            raise HTTPException(400, "limit must be an integer 1..200")
        audit(principal, "operator_read_outcomes", "summary")
        try:
            data = await asyncio.to_thread(service.outcomes.summary, principal.tenant_id, limit)
        except Exception:
            raise HTTPException(503, "Outcome storage unavailable")
        return reply(data)


    # --- live action policy (hosted portal rules) ---
    import asyncio as _asyncio
    import hashlib as _hashlib
    import os as _os
    from pathlib import Path as _Path
    policy_lock = _asyncio.Lock()
    GUARDS = ("require_approval", "require_delegation", "sensitive_data", "transaction_policy", "ci_scope",
              "ci_delegation_max_ttl", "engagement_scope", "require_receipt")

    def mutable_policy():
        policy = deps.action_policy
        signed = any(_os.environ.get(name) for name in ("ACTION_POLICY_MANIFEST_PATH", "ACTION_POLICY_SIGNATURE_PATH",
                                                         "ACTION_POLICY_TRUST_FILE"))
        if (policy is None or _os.environ.get("ACTION_POLICY_MUTABLE") != "true" or not _os.environ.get("ACTION_POLICY_PATH")
                or signed or _os.environ.get("ACTION_POLICY_SIGNATURE_REQUIRED") == "true"):
            raise HTTPException(409, "Action policy is not editable on this gateway")
        if deps.audit is None:
            raise HTTPException(503, "Audit must be enabled")
        return policy

    def digest(document):
        return _hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    @router.get("/action-policy")
    async def read_action_policy(request: Request):
        from interceptor.action_policy import POLICY_CAPABILITIES
        principal = request.state.principal
        document = mutable_policy().document()
        if any(rule.get("tenant") != principal.tenant_id for rule in document["rules"]):
            raise HTTPException(403, "Policy covers another tenant")
        return reply({"policy": document, "sha256": digest(document), "capabilities": list(POLICY_CAPABILITIES)})

    def expected_revision(request):
        """The digest from If-Match, or None when absent (older portals). Malformed is refused."""
        value = request.headers.get("if-match")
        if value is None:
            return None
        value = value.strip()
        if value.startswith("W/"):
            raise HTTPException(400, "If-Match must be a strong policy digest")
        value = value.strip('"')
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise HTTPException(400, "If-Match must be the policy sha256 from GET /admin/security/action-policy")
        return value

    @router.put("/action-policy")
    async def replace_action_policy(request: Request):
        # Replaces the whole policy for this tenant. Validated completely (one
        # shared strict validator, EG-01) before anything is written; checked
        # against the editor's revision (If-Match, EG-03) under the write lock;
        # audited before the change; published durably and atomically (EG-02),
        # then swapped in place so every component sees it on the next call.
        from interceptor.action_policy import ActionPolicyError, referenced_tools, validate_document
        from interceptor import policy_store
        principal = request.state.principal
        policy = mutable_policy()
        expected = expected_revision(request)
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > 262144:
                raise HTTPException(413, "Policy too large")
        try:
            document = json.loads(raw)
        except (ValueError, TypeError):
            raise HTTPException(400, "Policy must be JSON")
        if not isinstance(document, dict):
            raise HTTPException(400, "Policy must be a JSON object")
        if document.get("enabled") is not True:
            raise HTTPException(400, "The policy must stay enabled")
        try:
            candidate = validate_document(document, editable=True)
        except (ActionPolicyError, TypeError, AttributeError) as exc:
            raise HTTPException(400, "Invalid policy: " + str(exc)[:200])
        if any(rule["tenant"] != principal.tenant_id for rule in candidate.rules):
            raise HTTPException(403, "Every rule must name exactly this tenant")
        pinned = set(getattr(deps.schema_lock, "locks", {}) or {})
        unknown = sorted(referenced_tools(candidate) - pinned)
        if unknown:
            raise HTTPException(400, "Policy names tools that are not approved: " + ", ".join(unknown)[:200])
        workflow = getattr(getattr(deps, "protections", None), "workflow", None)
        for tool, binding in candidate.bindings.items():
            if binding.get("require_workflow_approval") and workflow is None:
                raise HTTPException(400, "Workflow approval is not configured on this gateway")
            if any(key in binding for key in GUARDS if binding.get(key) not in (None, False)) and deps.runtime_security is None:
                raise HTTPException(400, "Guarded bindings need runtime security")
            if binding.get("require_receipt") and getattr(deps.runtime_security, "receipt_verifier", None) is None:
                # EG-17: completion of a receipt-required tool could never be proven here.
                raise HTTPException(400, "Receipt-required tools need provider receipt keys (PROVIDER_RECEIPT_KEYS_FILE) "
                                         "on this gateway")
        normalized = candidate.document(); sha = digest(normalized)
        async with policy_lock:
            if expected is not None and digest(policy.document()) != expected:
                raise HTTPException(409, "The policy changed since it was loaded; reload it and apply your edit again")
            audit(principal, "operator_replace_action_policy", "%s:%s" % (candidate.version, sha))
            data = (json.dumps(normalized, sort_keys=True, indent=1) + "\n").encode()
            try:
                policy_store.publish(_os.environ["ACTION_POLICY_PATH"], data)
            except policy_store.PolicyStoreUncertain:
                # The file holds the complete new policy: serve what a restart would load.
                policy.replace(normalized)
                raise HTTPException(503, "Policy saved but storage sync is uncertain; reload and check it")
            except OSError:
                raise HTTPException(503, "Policy storage unavailable; policy unchanged")
            policy.replace(normalized)
            try:
                audit(principal, "operator_action_policy_committed", "%s:%s" % (candidate.version, sha))
                committed = True
            except HTTPException:
                committed = False   # the change stands; the pre-change record already names it
        return reply({"version": candidate.version, "sha256": sha, "commit_recorded": committed})
    # --- end live action policy ---

    @router.post("/approvals")
    async def issue(request: Request):
        service = runtime(); principal = request.state.principal
        data = await body(request, ("agent", "tool", "arguments"), ("ttl_seconds",))
        agent, tool = text(data["agent"]), text(data["tool"])
        decision = service.policy.authorize(principal.tenant_id, agent, tool, data["arguments"])
        if not decision.allowed:
            raise HTTPException(403, "Action is not granted by policy")
        ttl = data.get("ttl_seconds", 300)
        if type(ttl) is not int or not 1 <= ttl <= 3600:
            raise HTTPException(400, "TTL must be an integer from 1 to 3600 seconds")
        audit(principal, "operator_issue_approval", tool)
        result = service.approvals.issue(tenant=principal.tenant_id, agent=agent, tool=tool,
            action=decision.action, resources=dict(decision.resources), arguments=data["arguments"],
            approver=principal.agent_id, ttl_seconds=ttl)
        return reply(result)

    @router.post("/approvals/{approval_id}/revoke")
    async def revoke(approval_id: str, request: Request):
        service = runtime(); principal = request.state.principal
        text(approval_id)
        audit(principal, "operator_revoke_approval", approval_id)
        service.approvals.revoke_for_tenant(approval_id, principal.tenant_id)
        return reply({"status": "revoked_or_absent"})

    @router.get("/approvals/{approval_id}")
    async def approval_status(approval_id: str, request: Request):
        service=runtime(); principal=request.state.principal
        text(approval_id)
        audit(principal,'operator_read_approval',approval_id)
        try:
            result=service.approvals.status(approval_id,principal.tenant_id)
        except Exception:
            raise HTTPException(503,'Approval storage unavailable')
        if result is None: raise HTTPException(404,'Approval not found')
        return reply(result)

    @router.post("/approvals/{approval_id}/recover")
    async def recover_approval(approval_id: str, request: Request):
        service=runtime(); principal=request.state.principal
        text(approval_id)
        data=await body(request,('agent','tool','arguments'))
        agent,tool=text(data['agent']),text(data['tool'])
        decision=service.policy.authorize(principal.tenant_id,agent,tool,data['arguments'])
        if not decision.allowed: raise HTTPException(403,'Action is not granted by current policy')
        audit(principal,'operator_recover_approval',approval_id)
        try:
            result=service.approvals.recover(approval_id,tenant=principal.tenant_id,agent=agent,tool=tool,
                action=decision.action,resources=dict(decision.resources),arguments=data['arguments'])
        except ValueError:
            raise HTTPException(409,'Approval is unavailable for recovery')
        except Exception:
            raise HTTPException(503,'Approval recovery uncertain; inspect status before retrying')
        return reply(result)

    def workflow_gate():
        gate = getattr(getattr(deps, "protections", None), "workflow", None)
        if gate is None or deps.audit is None:
            raise HTTPException(503, "Workflow approval and audit must be enabled")
        return gate

    @router.post("/workflow-approvals")
    async def issue_workflow_approval(request: Request):
        # Called by the orchestrator's approval node (for example n8n) once a
        # human approved this exact run step. The one-time grant binds tenant,
        # workflow, run, node, tool, action, resources and argument digest.
        from interceptor.workflow_approval import WorkflowApprovalError
        gate = workflow_gate(); principal = request.state.principal
        data = await body(request, ("workflow_id", "run_id", "node_id", "tool", "arguments"), ("ttl_seconds",))
        workflow_id, run_id, node_id, tool = (text(data[name]) for name in ("workflow_id", "run_id", "node_id", "tool"))
        if not isinstance(data["arguments"], dict):
            raise HTTPException(400, "Arguments must be an object")
        ttl = data.get("ttl_seconds", 300)
        if type(ttl) is not int or not 1 <= ttl <= 3600:
            raise HTTPException(400, "TTL must be an integer from 1 to 3600 seconds")
        if not gate.required(tool):
            raise HTTPException(400, "Tool does not require workflow approval")
        try:
            gate.coordinates(tool, data["arguments"])
        except WorkflowApprovalError:
            raise HTTPException(400, "Arguments do not address the tool's bound action and resources")
        audit(principal, "operator_issue_workflow_approval", f"{tool}:{workflow_id}:{run_id}:{node_id}")
        try:
            result = gate.issue(tenant=principal.tenant_id, workflow_id=workflow_id, run_id=run_id,
                node_id=node_id, tool=tool, arguments=data["arguments"], approver=principal.agent_id, ttl_seconds=ttl)
        except ValueError:
            raise HTTPException(400, "Invalid workflow approval request")
        except Exception:
            raise HTTPException(503, "Workflow approval storage unavailable")
        return reply(result)

    @router.get("/workflow-approvals/{grant_id}")
    async def workflow_approval_status(grant_id: str, request: Request):
        gate = workflow_gate(); principal = request.state.principal
        text(grant_id)
        audit(principal, "operator_read_workflow_approval", grant_id)
        try:
            result = gate.store.status(grant_id, principal.tenant_id)
        except Exception:
            raise HTTPException(503, "Workflow approval storage unavailable")
        if result is None:
            raise HTTPException(404, "Workflow approval not found")
        return reply(result)

    @router.post("/containment")
    async def contain(request: Request):
        service = runtime(); principal = request.state.principal
        data = await body(request, ("kind", "value"))
        if not isinstance(data["kind"], str) or data["kind"] not in {"agent", "tool", "tenant"}:
            raise HTTPException(400, "Unsupported containment kind")
        value = text(data["value"])
        if data["kind"] == "tenant": value = principal.tenant_id
        audit(principal, "operator_emergency_revoke", data["kind"]+":"+value)
        service.approvals.emergency_revoke(principal.tenant_id, data["kind"], value)
        # EG-07: from this acknowledgement on, no new covered call reaches the upstream.
        # Calls already dispatched are not interrupted; their number is reported here.
        from interceptor import emergency_stop
        return reply({"status": "containment_active", "kind": data["kind"], "value": value,
                      "in_flight": emergency_stop.in_flight(deps).count(principal.tenant_id),
                      "covers": STOP_COVERAGE[data["kind"]]})

    @router.get("/quarantine")
    async def list_quarantine(request: Request):
        # Approved definitions that changed upstream: hidden from tools/list and
        # refused on every call until an operator reviews and re-approves them.
        lock = getattr(deps, "schema_lock", None)
        names = sorted(getattr(lock, "quarantined", ()) or ())
        tools = [n for n in names if ":" not in n]
        other = [n for n in names if ":" in n]  # prompt:, resource:, resource-template:
        return reply({"tools": tools, "other": other})

    @router.get("/containment")
    async def list_containment(request: Request):
        service = runtime(); principal = request.state.principal
        return reply({"active": service.approvals.emergency_list(principal.tenant_id), "coverage": STOP_COVERAGE})

    @router.post("/containment/lift")
    async def lift_containment(request: Request):
        # Undo of an emergency stop; audited like the stop itself.
        service = runtime(); principal = request.state.principal
        data = await body(request, ("kind", "value"))
        if not isinstance(data["kind"], str) or data["kind"] not in {"agent", "tool", "tenant"}:
            raise HTTPException(400, "Unsupported containment kind")
        value = principal.tenant_id if data["kind"] == "tenant" else text(data["value"])
        audit(principal, "operator_emergency_lift", data["kind"]+":"+value)
        lifted = service.approvals.lift_emergency(principal.tenant_id, data["kind"], value)
        return reply({"status": "lifted" if lifted else "not_active", "kind": data["kind"], "value": value})

    @router.post("/revocations")
    async def create_revocation(request: Request):
        principal = request.state.principal
        data = await body(request, ("target_type", "target_value"), ("reason",))
        target_type, target_value = text(data["target_type"]), text(data["target_value"])
        reason = text(data.get("reason", ""))
        coordinator = getattr(deps, "revocation_coordinator", None)
        if coordinator is None and deps.runtime_security is not None:
            coordinator = getattr(deps.runtime_security, "revocation_coordinator", None)
        if coordinator is None:
            raise HTTPException(503, "Revocation coordinator not configured")
        audit(principal, "operator_create_revocation", f"{target_type}:{target_value}")
        result = coordinator.revoke(
            principal.tenant_id, target_type, target_value, reason=reason
        )
        return reply({"status": "propagated", **result})

    @router.get("/revocations")
    async def get_revocations(request: Request):
        principal = request.state.principal
        coordinator = getattr(deps, "revocation_coordinator", None)
        if coordinator is None and deps.runtime_security is not None:
            coordinator = getattr(deps.runtime_security, "revocation_coordinator", None)
        if coordinator is None:
            raise HTTPException(503, "Revocation coordinator not configured")
        return reply({"revocations": coordinator.list_revocations(principal.tenant_id)})

    @router.post("/identities/{agent}/offboard")
    async def offboard_identity(agent: str, request: Request):
        registry = identities(); principal = request.state.principal
        agent = text(agent)
        audit(principal, "operator_offboard_identity", agent)
        registry.offboard(principal.tenant_id, agent)
        if deps.runtime_security is not None:
            coordinator = getattr(deps.runtime_security, "revocation_coordinator", None)
            if coordinator is not None:
                coordinator.revoke(principal.tenant_id, "agent", agent, reason="operator_offboard_identity")
            else:
                deps.runtime_security.approvals.revoke_agent_approvals(principal.tenant_id, agent)
                deps.runtime_security.delegations.revoke_subject(principal.tenant_id, agent)
        return reply({"status": "identity_disabled", "agent": agent})

    @router.post("/identities/{agent}/reinstate")
    async def reinstate_identity(agent: str, request: Request):
        registry = identities(); principal = request.state.principal
        agent = text(agent)
        audit(principal, "operator_reinstate_identity", agent)
        registry.reinstate(principal.tenant_id, agent)
        return reply({"status": "identity_enabled_fresh_token_required", "agent": agent})

    @router.post("/delegations")
    async def delegate(request: Request):
        service=runtime(); principal=request.state.principal
        data=await body(request,("agent","session_id","capabilities"),("ttl_seconds",))
        agent,session=text(data['agent']),text(data['session_id'])
        capabilities=data['capabilities']; ttl=data.get('ttl_seconds',300)
        if not isinstance(capabilities,list) or not 1<=len(capabilities)<=32:
            raise HTTPException(400,"Expected 1..32 concrete capabilities")
        for capability in capabilities: text(capability)
        if type(ttl) is not int or not 1<=ttl<=3600:
            raise HTTPException(400,"Invalid delegation TTL")
        audit(principal,'operator_issue_delegation',agent)
        token=service.delegations.issue_root(tenant=principal.tenant_id,subject=agent,session_id=session,capabilities=capabilities,ttl_seconds=ttl)
        return reply({'token':token,'delegation_id':service.delegations.verify(token)['id'],'expires_in':ttl})

    @router.post('/delegations/{delegation_id}/revoke')
    async def revoke_delegation(delegation_id: str, request: Request):
        service=runtime(); principal=request.state.principal
        text(delegation_id)
        audit(principal,'operator_revoke_delegation',delegation_id)
        service.delegations.revoke_for_tenant(delegation_id,principal.tenant_id)
        return reply({'status':'revoked_or_absent'})

    @router.post('/audit/export')
    async def export_audit(request: Request):
        principal=request.state.principal
        if deps.audit_governance is None or deps.audit is None:
            raise HTTPException(503,'Audit governance is not configured')
        data=await body(request,(),('after_seq','limit','outcomes'))
        audit(principal,'operator_export_audit','tenant:'+principal.tenant_id)
        try:
            envelope=deps.audit_governance.export(principal.tenant_id,
                after_seq=data.get('after_seq',-1),limit=data.get('limit',500),
                outcomes=data.get('outcomes'))
        except ValueError as exc:
            raise HTTPException(400,str(exc))
        except Exception:
            raise HTTPException(503,'Audit evidence export unavailable')
        return reply(envelope)

    @router.post('/lineage/export')
    async def export_lineage(request: Request):
        principal=request.state.principal
        service=runtime()
        if service.call_graph is None:
            raise HTTPException(503,'Call graph proof is not configured')
        data=await body(request,('intent_id',))
        intent_id=text(data['intent_id'])
        audit(principal,'operator_export_lineage',intent_id)
        try:
            envelope=service.call_graph.export(principal.tenant_id,intent_id)
        except ValueError as exc:
            raise HTTPException(404,str(exc))
        except Exception:
            raise HTTPException(503,'Call graph export unavailable')
        return reply(envelope)

    @router.get('/inventory/{view}')
    async def inventory(view: str, request: Request):
        principal = request.state.principal
        if deps.inventory is None or deps.audit is None:
            raise HTTPException(503, 'Inventory and audit must be enabled')
        params = request.query_params
        if set(params) - {'after_seq', 'limit', 'agent', 'tool', 'action', 'status'} or len(params.multi_items()) != len(params):
            raise HTTPException(400, 'Invalid inventory query fields')
        audit(principal, 'operator_read_inventory', view)
        try:
            data = deps.inventory.query(principal.tenant_id, view,
                after_seq=int(params.get('after_seq', '0')), limit=int(params.get('limit', '50')),
                **{key: params[key] for key in ('agent', 'tool', 'action', 'status') if key in params})
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except Exception:
            raise HTTPException(503, 'Inventory unavailable')
        return reply(data)

    return router


def operator_page():
    from pathlib import Path
    import secrets
    from fastapi.responses import HTMLResponse
    nonce = secrets.token_urlsafe(24)
    html = (Path(__file__).parent / "assets" / "operator.html").read_text(encoding="utf-8")
    return HTMLResponse(html.replace("__NONCE__", nonce), headers={
        "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
        "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"})
