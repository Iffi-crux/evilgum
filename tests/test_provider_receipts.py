import base64
import json
import time
from dataclasses import asdict

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from interceptor.provider_receipts import ProviderReceiptVerifier, DOMAIN, canonical_receipt
from interceptor.outcomes import OutcomeLedger
from tests.conftest import make_token
from tests.test_runtime_security import runtime, credentials


def sign(key, payload, key_id="test-provider-key"):
    envelope = dict(key_id=key_id, payload=payload,
        signature=base64.urlsafe_b64encode(key.sign(DOMAIN+canonical_receipt(payload))).decode())
    return base64.urlsafe_b64encode(canonical_receipt(envelope)).decode()


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["valid", "forged", "tenant", "agent", "tool", "action", "resource_digest",
    "argument_digest", "policy_version", "intent_id", "provider", "expired", "future", "unknown_key", "missing"])
async def test_receipts_through_gateway(build, runtime, case):
    key = Ed25519PrivateKey.generate()
    runtime.receipt_verifier = ProviderReceiptVerifier({("local-provider", "test-provider-key"): key.public_key()})
    observations, effects = [], []
    def provider(request):
        effects.append(json.loads(request.content))
        intent = runtime.attestor.verify(request.headers["x-evilgum-attestation"])
        now = int(time.time())
        payload = {**asdict(intent), "version": 1, "event_id": "provider-event-1", "state": "COMPLETED",
            "issued_at": now, "expires_at": now+60}
        if case in {"tenant", "agent", "tool", "action", "resource_digest", "argument_digest", "policy_version", "intent_id", "provider"}:
            payload[case] = "changed"
        if case == "expired": payload.update(issued_at=now-100, expires_at=now)
        if case == "future": payload.update(issued_at=now+100, expires_at=now+150)
        receipt = sign(Ed25519PrivateKey.generate() if case == "forged" else key, payload,
            key_id="unknown" if case == "unknown_key" else "test-provider-key")
        observations.append((intent.intent_id, receipt))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}},
            headers={} if case == "missing" else {"X-EvilGum-Receipt": receipt})
    class Audit:
        def append(self, event): pass
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as upstream:
        app, deps, _, priv = build(roles={"agent-1": ["calculate_math"]}, upstream=upstream, audit=Audit())
        deps.action_policy, deps.runtime_security = runtime.policy, runtime
        args = {"workspace": "test", "a": 2, "b": 3}
        headers = {**credentials(runtime, args), "Authorization": "Bearer "+make_token(priv),
            "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
        message = dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name="calculate_math", arguments=args))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/mcp", headers=headers, json=message)
    intent_id, receipt = observations[0]
    assert len(effects) == 1
    if case == "valid":
        assert "error" not in response.json()
        assert runtime.outcomes.get(intent_id)["state"] == "COMPLETED"
        # Reopening durable state does not make a receipt execute twice.
        runtime.outcomes = OutcomeLedger(runtime.outcomes.path)
        assert runtime.reconcile_receipt(intent_id, receipt) == "DUPLICATE"
    elif case == "missing":
        assert runtime.outcomes.get(intent_id)["state"] == "ACCEPTED"
        # A delayed signed statement can reconcile an uncertain outcome.
        runtime.after_dispatch(intent_id, failed=True)
        assert runtime.outcomes.get(intent_id)["state"] == "UNKNOWN"
        assert runtime.reconcile_receipt(intent_id, receipt) == "COMPLETED"
    else:
        assert response.status_code == 502
        assert runtime.outcomes.get(intent_id)["state"] == "UNKNOWN"
        assert "do not automatically retry" in response.json()["error"]["message"]


def test_event_id_cannot_be_reused_for_another_intent(tmp_path):
    ledger = OutcomeLedger(tmp_path/"outcomes.db")
    ledger.intend("one", "t", "{}")
    ledger.intend("two", "t", "{}")
    assert ledger.apply("event", "one", "COMPLETED", detail="digest") == "COMPLETED"
    assert ledger.apply("event", "two", "COMPLETED", detail="digest") == "CONFLICT"
    assert ledger.get("two")["state"] == "INTENDED"
