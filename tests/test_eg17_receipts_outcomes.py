"""EG-17: provider acceptance is weaker than proof of an effect.

Receipt-required mode for high-impact tools, accepted / completed / unknown as
distinct recorded states, a scheduled reconciliation of overdue intents against
signed evidence with an alert, and no automatic replay of an uncertain side
effect (including after a restart). Synthetic data and in-process providers only.
"""
import asyncio
import base64
import json
import sqlite3
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from interceptor.action_policy import ActionPolicyEngine, ActionPolicyError, POLICY_CAPABILITIES, validate_document
from interceptor.approvals import ApprovalStore
from interceptor.coverage import GatewayAttestor
from interceptor.delegation import DelegationAuthority
from interceptor.outcomes import OutcomeLedger
from interceptor.provider_receipts import BINDINGS, DOMAIN, ProviderReceiptVerifier, canonical_receipt
from interceptor.runtime_security import RuntimeSecurity
from tests.conftest import make_token

PROVIDER = "local-provider"
TOOL = "transfer_funds"


def receipt_policy(*, required=True, deadline=300, extra=None):
    binding = {"static_action": "transfer", "resources": {"workspace": "workspace"}}
    if required:
        binding["require_receipt"] = True
        if deadline is not None:
            binding["receipt_deadline_seconds"] = deadline
    binding.update(extra or {})
    return {"enabled": True, "version": "eg17-v1", "bindings": {TOOL: binding},
            "rules": [{"effect": "allow", "tenant": "default", "agent": "agent-1", "tool": TOOL,
                       "actions": ["transfer"], "resources": [{"workspace": "test"}]}]}


class Clock:
    def __init__(self, now=1_000_000):
        self.now = now

    def __call__(self):
        return self.now


class Audit:
    def __init__(self, fail_on=None):
        self.records, self.fail_on = [], fail_on

    def append(self, event):
        if self.fail_on and event.get("outcome") == self.fail_on:
            raise OSError("synthetic audit outage")
        self.records.append(event)


class Principal:
    tenant_id, agent_id, session_id, identity = "default", "agent-1", "sess-1", None


def sign(key, payload, key_id="k1"):
    envelope = dict(key_id=key_id, payload=payload,
                    signature=base64.urlsafe_b64encode(key.sign(DOMAIN + canonical_receipt(payload))).decode())
    return base64.urlsafe_b64encode(canonical_receipt(envelope)).decode()


def receipt_for(key, intent, state="COMPLETED", event_id="provider-event-1"):
    """A provider-signed statement about one persisted gateway intent."""
    coordinates = json.loads(intent["coordinates"])
    now = int(time.time())
    payload = {**{k: coordinates[k] for k in BINDINGS}, "intent_id": intent["id"], "version": 1,
               "event_id": event_id, "state": state, "issued_at": now, "expires_at": now + 60}
    return sign(key, payload)


def make_runtime(path, clock, *, policy=None, verifier=True):
    key = Ed25519PrivateKey.generate()
    runtime = RuntimeSecurity(ActionPolicyEngine(policy or receipt_policy()), ApprovalStore(path),
                              DelegationAuthority(b"x" * 32, path=path), OutcomeLedger(path, clock=clock),
                              attestor=GatewayAttestor(b"y" * 32), provider=PROVIDER,
                              receipt_verifier=ProviderReceiptVerifier({(PROVIDER, "k1"): key.public_key()})
                              if verifier else None)
    return runtime, key


def dispatch(runtime, audit=None):
    element = {"params": {"name": TOOL, "arguments": {"workspace": "test", "amount": 5}}}
    intent_id, _ = runtime.before_dispatch(Principal(), element, {}, audit or Audit())
    return intent_id


# ---- policy contract ---------------------------------------------------------

def test_receipt_fields_validate_and_old_policies_still_load():
    engine = validate_document(receipt_policy(), editable=True)
    assert engine.bindings[TOOL]["require_receipt"] is True
    assert "receipt_required" in POLICY_CAPABILITIES
    # A policy written before EG-17 (no receipt keys) loads unchanged: no migration step.
    old = receipt_policy(required=False)
    assert validate_document(old).document() == old
    # Deadline alone, wrong types and out-of-range deadlines are refused, never ignored.
    for bad in ({"receipt_deadline_seconds": 300}, {"require_receipt": "yes"},
                {"require_receipt": True, "receipt_deadline_seconds": 5},
                {"require_receipt": True, "receipt_deadline_seconds": 10**9},
                {"require_receipt": True, "receipt_deadline_seconds": True},
                {"require_receipt": False, "receipt_deadline_seconds": 300}):
        with pytest.raises(ActionPolicyError):
            validate_document(receipt_policy(required=False, extra=bad))


def test_receipt_required_without_receipt_trust_is_refused_before_any_intent(tmp_path):
    runtime, _ = make_runtime(tmp_path / "s.db", Clock(), verifier=False)
    with pytest.raises(ValueError, match="receipt"):
        dispatch(runtime)
    with sqlite3.connect(tmp_path / "s.db") as db:
        assert db.execute("SELECT COUNT(*) FROM intents").fetchone()[0] == 0


# ---- distinct states ---------------------------------------------------------

def test_legitimate_missing_receipt_is_accepted_not_completed(tmp_path):
    clock = Clock()
    runtime, _ = make_runtime(tmp_path / "s.db", clock)
    intent_id = dispatch(runtime)
    assert runtime.after_dispatch(intent_id) is True      # the provider's answer is passed on
    intent = runtime.outcomes.get(intent_id)
    assert intent["state"] == "ACCEPTED"
    assert intent["receipt_required"] is True and intent["deadline"] == clock.now + 300
    summary = runtime.outcomes.summary("default")
    assert summary["counts"]["ACCEPTED"] == 1 and summary["counts"]["COMPLETED"] == 0
    assert summary["recent"][0]["state"] == "ACCEPTED" and summary["recent"][0]["overdue"] is False


def test_default_deadline_applies_when_none_is_configured(tmp_path):
    clock = Clock()
    runtime, _ = make_runtime(tmp_path / "s.db", clock, policy=receipt_policy(deadline=None))
    intent_id = dispatch(runtime)
    assert runtime.outcomes.get(intent_id)["deadline"] == clock.now + 900


def test_ordinary_tools_keep_no_deadline(tmp_path):
    runtime, _ = make_runtime(tmp_path / "s.db", Clock(), policy=receipt_policy(required=False))
    intent_id = dispatch(runtime)
    runtime.after_dispatch(intent_id)
    intent = runtime.outcomes.get(intent_id)
    assert intent["state"] == "ACCEPTED" and intent["deadline"] is None and intent["receipt_required"] is False


def test_delayed_completion_before_and_after_the_deadline(tmp_path):
    from interceptor.outcome_reconciler import OutcomeReconciler
    clock = Clock()
    runtime, key = make_runtime(tmp_path / "s.db", clock)
    audit = Audit()
    reconciler = OutcomeReconciler(runtime, audit=audit, clock=clock)
    on_time, late = dispatch(runtime), dispatch(runtime)
    runtime.after_dispatch(on_time); runtime.after_dispatch(late)
    clock.now += 120
    assert runtime.reconcile_receipt(on_time, receipt_for(key, runtime.outcomes.get(on_time))) == "COMPLETED"
    clock.now += 400                                        # past the 300 s deadline
    result = reconciler.run_once()
    assert result["overdue"] == [late] and on_time not in result["overdue"]
    assert runtime.outcomes.get(late)["state"] == "UNKNOWN" and runtime.outcomes.get(late)["overdue"] is True
    overdue = [r for r in audit.records if r["outcome"] == "outcome_overdue"]
    assert len(overdue) == 1 and overdue[0]["intent_id"] == late and overdue[0]["reason_code"] == "receipt_overdue"
    assert overdue[0]["prior_state"] == "ACCEPTED" and overdue[0]["tool"] == TOOL
    # The provider's signed receipt arrives late: completion is still recorded.
    assert runtime.reconcile_receipt(late, receipt_for(key, runtime.outcomes.get(late), event_id="late")) == "COMPLETED"
    assert runtime.outcomes.get(late)["state"] == "COMPLETED" and runtime.outcomes.get(late)["overdue"] is True
    assert reconciler.run_once()["overdue"] == []           # no second alert for the same intent
    assert len([r for r in audit.records if r["outcome"] == "outcome_overdue"]) == 1


def test_duplicate_provider_events_are_idempotent(tmp_path):
    runtime, key = make_runtime(tmp_path / "s.db", Clock())
    intent_id = dispatch(runtime)
    runtime.after_dispatch(intent_id)
    receipt = receipt_for(key, runtime.outcomes.get(intent_id))
    assert runtime.reconcile_receipt(intent_id, receipt) == "COMPLETED"
    assert runtime.reconcile_receipt(intent_id, receipt) == "DUPLICATE"
    # Reopened durable state: the same provider event is still a duplicate.
    runtime.outcomes = OutcomeLedger(runtime.outcomes.path)
    assert runtime.reconcile_receipt(intent_id, receipt) == "DUPLICATE"
    # A different event for the same state does not change anything.
    assert runtime.reconcile_receipt(intent_id, receipt_for(key, runtime.outcomes.get(intent_id), event_id="e2")) == "COMPLETED"
    # A provider event that contradicts a final state is refused.
    with pytest.raises(ValueError):
        runtime.reconcile_receipt(intent_id, receipt_for(key, runtime.outcomes.get(intent_id), "REJECTED", event_id="e3"))
    with sqlite3.connect(runtime.outcomes.path) as db:
        states = [r[0] for r in db.execute("SELECT state FROM outcome_events WHERE intent_id=?", (intent_id,))]
    assert states.count("COMPLETED") == 2 and "REJECTED" not in states


# ---- scheduled reconciliation ------------------------------------------------

def test_stale_intents_reconciled_against_signed_evidence(tmp_path):
    from interceptor.outcome_reconciler import OutcomeReconciler
    clock = Clock()
    runtime, key = make_runtime(tmp_path / "s.db", clock)
    good, forged, absent = dispatch(runtime), dispatch(runtime), dispatch(runtime)
    for intent_id in (good, forged, absent):
        runtime.after_dispatch(intent_id)
    asked = []

    def evidence(intent):
        asked.append(intent["id"])
        if intent["id"] == good:
            return receipt_for(key, intent)
        if intent["id"] == forged:
            return receipt_for(Ed25519PrivateKey.generate(), intent)
        return None
    audit = Audit()
    reconciler = OutcomeReconciler(runtime, audit=audit, evidence=evidence, clock=clock)
    assert reconciler.run_once() == {"overdue": [], "resolved": [], "evidence_rejected": []}  # nothing due yet
    clock.now += 301
    result = reconciler.run_once()
    assert result["resolved"] == [good]
    assert sorted(result["overdue"]) == sorted([forged, absent]) and result["evidence_rejected"] == [forged]
    assert runtime.outcomes.get(good)["state"] == "COMPLETED"
    assert runtime.outcomes.get(forged)["state"] == runtime.outcomes.get(absent)["state"] == "UNKNOWN"
    assert sorted(asked) == sorted([good, forged, absent])
    outcomes = [r["outcome"] for r in audit.records]
    assert outcomes.count("outcome_reconciled") == 1 and outcomes.count("outcome_evidence_rejected") == 1
    assert outcomes.count("outcome_overdue") == 2
    # Audit records carry identifiers and typed reasons only, never arguments or resources.
    assert all("amount" not in json.dumps(r) and "test" not in json.dumps(r.get("detail", "")) for r in audit.records)


def test_overdue_intents_alert_and_stale_dispatches_become_unknown(tmp_path):
    from interceptor.outcome_reconciler import OutcomeReconciler, tick
    clock = Clock()
    runtime, _ = make_runtime(tmp_path / "s.db", clock, policy=receipt_policy(required=False))
    crashed = dispatch(runtime)                     # intent recorded, process died before after_dispatch
    answered = dispatch(runtime); runtime.after_dispatch(answered)
    audit, alerts = Audit(), []

    async def alert(kind, details):
        alerts.append((kind, details))
    reconciler = OutcomeReconciler(runtime, audit=audit, stale_after=3600, clock=clock)
    clock.now += 3601
    asyncio.run(tick(reconciler, alert))
    assert runtime.outcomes.get(crashed)["state"] == "UNKNOWN"
    # An ordinary (not receipt-required) tool the provider answered is not overdue.
    assert runtime.outcomes.get(answered)["state"] == "ACCEPTED"
    assert [r["reason_code"] for r in audit.records if r["outcome"] == "outcome_overdue"] == ["intent_stale"]
    assert alerts and alerts[0][0] == "ProviderOutcomeOverdue" and "1" in alerts[0][1]
    alerts.clear()
    asyncio.run(tick(reconciler, alert))
    assert alerts == []


def test_unknown_receipt_required_intent_alerts_once_at_its_deadline(tmp_path):
    from interceptor.outcome_reconciler import OutcomeReconciler
    clock = Clock()
    runtime, _ = make_runtime(tmp_path / "s.db", clock)
    intent_id = dispatch(runtime)
    runtime.after_dispatch(intent_id, failed=True)          # timeout: already UNKNOWN
    audit = Audit()
    reconciler = OutcomeReconciler(runtime, audit=audit, clock=clock)
    assert reconciler.run_once()["overdue"] == []
    clock.now += 301
    assert reconciler.run_once()["overdue"] == [intent_id]
    assert reconciler.run_once()["overdue"] == []
    assert runtime.outcomes.get(intent_id)["state"] == "UNKNOWN"
    assert [r["prior_state"] for r in audit.records if r["outcome"] == "outcome_overdue"] == ["UNKNOWN"]


def test_audit_outage_stops_reconciliation_without_marking(tmp_path):
    from interceptor.outcome_reconciler import OutcomeReconciler, tick
    clock = Clock()
    runtime, _ = make_runtime(tmp_path / "s.db", clock)
    intent_id = dispatch(runtime); runtime.after_dispatch(intent_id)
    clock.now += 301
    alerts = []

    async def alert(kind, details):
        alerts.append(kind)
    asyncio.run(tick(OutcomeReconciler(runtime, audit=Audit(fail_on="outcome_overdue"), clock=clock), alert))
    # Unrecorded: the intent stays due, so the next run alerts again.
    assert runtime.outcomes.get(intent_id)["state"] == "ACCEPTED"
    assert alerts == ["OutcomeReconciliationFailed"]
    assert OutcomeReconciler(runtime, audit=Audit(), clock=clock).run_once()["overdue"] == [intent_id]


def test_reconciliation_settings_are_validated():
    from interceptor.outcome_reconciler import settings
    assert settings({}) == {"interval": 60, "stale_after": 3600}
    assert settings({"OUTCOME_RECONCILE_INTERVAL_SECONDS": "30", "OUTCOME_STALE_AFTER_SECONDS": "600"}) == {
        "interval": 30, "stale_after": 600}
    for bad in ({"OUTCOME_RECONCILE_INTERVAL_SECONDS": "1"}, {"OUTCOME_RECONCILE_INTERVAL_SECONDS": "x"},
                {"OUTCOME_STALE_AFTER_SECONDS": "10"}):
        with pytest.raises(RuntimeError):
            settings(bad)


def test_gateway_schedules_the_reconciliation():
    """The gateway's lifespan runs the reconciliation loop whenever runtime security is on."""
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1] / "interceptor" / "app.py").read_text(encoding="utf-8")
    assert "outcome_reconciler" in source and "run_forever" in source


def test_mark_stale_unknown_records_an_outcome_event(tmp_path):
    clock = Clock(100)
    ledger = OutcomeLedger(tmp_path / "o.db", clock=clock)
    ledger.intend("i1", "acme", "{}")
    clock.now = 200
    assert ledger.mark_stale_unknown(60) == ["i1"]
    with sqlite3.connect(tmp_path / "o.db") as db:
        assert db.execute("SELECT state FROM outcome_events WHERE intent_id='i1'").fetchall() == [("UNKNOWN",)]


def test_ledger_from_before_eg17_opens_and_stays_readable_by_old_code(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as db:     # the pre-EG-17 schema, with one intent
        db.executescript('''
        CREATE TABLE intents(id TEXT PRIMARY KEY,tenant TEXT,coordinates TEXT,state TEXT,created INTEGER,updated INTEGER,provider_receipt TEXT);
        CREATE TABLE outcome_events(event_id TEXT PRIMARY KEY,intent_id TEXT,state TEXT,at INTEGER,detail TEXT);
        INSERT INTO intents VALUES('old','t','{}','ACCEPTED',1,1,NULL);''')
    ledger = OutcomeLedger(path)
    assert ledger.get("old")["state"] == "ACCEPTED" and ledger.get("old")["deadline"] is None
    ledger.intend("new", "t", "{}", receipt_deadline_seconds=60)
    assert ledger.get("new")["receipt_required"] is True and ledger.get("new")["deadline"] is not None
    with sqlite3.connect(path) as db:     # what the previous release writes still fits (rollback)
        db.execute("INSERT INTO intents VALUES(?,?,?,?,?,?,NULL)", ("rollback", "t", "{}", "INTENDED", 1, 1))
        assert [r[1] for r in db.execute("PRAGMA table_info(intents)")] == [
            "id", "tenant", "coordinates", "state", "created", "updated", "provider_receipt"]


# ---- through the gateway -----------------------------------------------------

def _capabilities():
    from interceptor.config import PolicyConfig
    return {**PolicyConfig().capabilities, TOOL: set()}


def _gateway_call(runtime):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": TOOL, "arguments": {"workspace": "test", "amount": 5}}}


async def _post(build, runtime, provider, audit):
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app, deps, _, priv = build(roles={"agent-1": [TOOL]}, upstream=upstream, audit=audit,
                                   cfg_overrides={"capabilities": _capabilities()})
        deps.action_policy, deps.runtime_security = runtime.policy, runtime
        headers = {"Authorization": "Bearer " + make_token(priv), "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": "2025-11-25"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            return await client.post("/mcp", headers=headers, json=_gateway_call(runtime))


@pytest.mark.asyncio
async def test_gateway_missing_receipt_is_accepted_and_timeout_is_unknown(build, tmp_path):
    clock = Clock(int(time.time()))
    runtime, _ = make_runtime(tmp_path / "s.db", clock)
    effects = []

    def answered(request):
        effects.append(1)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
    audit = Audit()
    response = await _post(build, runtime, answered, audit)
    intent_id = next(r["intent_id"] for r in audit.records if r["outcome"] == "authorized_intent")
    assert response.status_code == 200 and "error" not in response.json()
    assert runtime.outcomes.get(intent_id)["state"] == "ACCEPTED"

    def timed_out(request):
        effects.append(1)
        raise httpx.ReadTimeout("synthetic timeout after a possible side effect")
    audit = Audit()
    response = await _post(build, runtime, timed_out, audit)
    intent_id = next(r["intent_id"] for r in audit.records if r["outcome"] == "authorized_intent")
    assert response.status_code == 502 and "do not automatically retry" in response.json()["error"]["message"]
    assert runtime.outcomes.get(intent_id)["state"] == "UNKNOWN"
    assert len(effects) == 2


@pytest.mark.asyncio
async def test_uncertain_side_effect_is_never_replayed_even_after_restart(build, tmp_path):
    from interceptor.outcome_reconciler import OutcomeReconciler
    clock = Clock(int(time.time()))
    runtime, key = make_runtime(tmp_path / "s.db", clock)
    effects = []

    def timed_out(request):
        effects.append(json.loads(request.content))
        raise httpx.ReadTimeout("synthetic timeout after a possible side effect")
    audit = Audit()
    await _post(build, runtime, timed_out, audit)
    intent_id = next(r["intent_id"] for r in audit.records if r["outcome"] == "authorized_intent")
    # Restart: new ledger and runtime over the same durable state, reconciliation runs repeatedly.
    for _ in range(3):
        clock.now += 1000
        restarted, _ = make_runtime(tmp_path / "s.db", clock)
        OutcomeReconciler(restarted, audit=Audit(), clock=clock).run_once()
        assert restarted.outcomes.get(intent_id)["state"] == "UNKNOWN"
    assert len(effects) == 1
    # The reconciler has no way to reach a provider: it holds no client and no dispatch path.
    reconciler = OutcomeReconciler(restarted, audit=Audit(), clock=clock)
    assert not any(isinstance(v, httpx.AsyncClient) or isinstance(v, httpx.Client) for v in vars(reconciler).values())


@pytest.mark.asyncio
async def test_operator_outcomes_view_shows_three_states_per_tenant(build, tmp_path):
    clock = Clock(int(time.time()))
    runtime, key = make_runtime(tmp_path / "s.db", clock)
    accepted, completed, unknown = dispatch(runtime), dispatch(runtime), dispatch(runtime)
    runtime.after_dispatch(accepted)
    runtime.after_dispatch(completed, receipt=receipt_for(key, runtime.outcomes.get(completed)))
    runtime.after_dispatch(unknown, failed=True)
    runtime.outcomes.intend("foreign-intent", "foreign", json.dumps({"tool": "foreign-only"}))
    audit = Audit()
    app, deps, _, priv = build(audit=audit, cfg_overrides={"audit_required": True})
    deps.runtime_security = runtime
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://gateway") as client:
        response = await client.get("/admin/security/outcomes?limit=10",
                                    headers={"Authorization": "Bearer " + make_token(priv, scopes="mcp.admin")})
        bad = await client.get("/admin/security/outcomes?limit=999",
                               headers={"Authorization": "Bearer " + make_token(priv, scopes="mcp.admin")})
        denied = await client.get("/admin/security/outcomes", headers={"Authorization": "Bearer " + make_token(priv)})
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["counts"]["ACCEPTED"] == data["counts"]["COMPLETED"] == data["counts"]["UNKNOWN"] == 1
    assert {row["intent_id"]: row["state"] for row in data["recent"]} == {
        accepted: "ACCEPTED", completed: "COMPLETED", unknown: "UNKNOWN"}
    assert all(row["tool"] == TOOL and row["receipt_required"] is True for row in data["recent"])
    assert "foreign" not in response.text and "amount" not in response.text and "workspace" not in response.text
    assert bad.status_code == 400 and denied.status_code in (401, 403)
    assert any(r.get("outcome") == "operator_read_outcomes" for r in audit.records)


@pytest.mark.asyncio
async def test_admin_refuses_receipt_required_policy_without_receipt_trust(build, tmp_path, monkeypatch):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(receipt_policy(required=False)))
    monkeypatch.setenv("ACTION_POLICY_MUTABLE", "true")
    monkeypatch.setenv("ACTION_POLICY_PATH", str(policy_path))
    for name in ("ACTION_POLICY_MANIFEST_PATH", "ACTION_POLICY_SIGNATURE_PATH", "ACTION_POLICY_TRUST_FILE",
                 "ACTION_POLICY_SIGNATURE_REQUIRED"):
        monkeypatch.delenv(name, raising=False)
    runtime, _ = make_runtime(tmp_path / "s.db", Clock(), policy=receipt_policy(required=False), verifier=False)
    app, deps, _, priv = build(audit=Audit(), cfg_overrides={"audit_required": True, "capabilities": _capabilities()},
                               action_policy=runtime.policy)
    deps.runtime_security = runtime
    headers = {"Authorization": "Bearer " + make_token(priv, scopes="mcp.admin")}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://gateway") as client:
        current = (await client.get("/admin/security/action-policy", headers=headers)).json()
        assert "receipt_required" in current["capabilities"]
        response = await client.put("/admin/security/action-policy", headers=headers, json=receipt_policy())
    assert response.status_code == 400 and "receipt" in response.json()["detail"].lower()
    assert json.loads(policy_path.read_text()) == receipt_policy(required=False)
