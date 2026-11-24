import base64
from concurrent.futures import ThreadPoolExecutor
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from interceptor.coverage import GatewayAttestor, CoverageLedger
from interceptor.approvals import ApprovalStore
from interceptor.supply_chain import SupplyChainVerifier, canonical, digest
from interceptor.fleet import RedisFleetState
from interceptor.action_policy import ActionPolicyEngine, ActionPolicyError
from tests.test_phase6_dataflow import intersects, engine


@pytest.mark.parametrize("sink", ["SEC RET TOK EN1 23", {"chunks":["SEC","RET","TOK","EN1","23"],"other":"unrelated"}, {"SECRETTOKEN123":"public"}])
def test_review_taint_bypasses(sink):
    assert intersects("SECRETTOKEN123",sink)


def test_supply_chain_restart_and_independent_verifiers(tmp_path):
    key=Ed25519PrivateKey.generate(); path=tmp_path/"supply.db"
    first=SupplyChainVerifier({"release":key.public_key()},path=path)
    second=SupplyChainVerifier({"release":key.public_key()},path=path)
    def verify(verifier,version,content=b"artifact"):
        m=dict(server_id="s",version=version,artifact_sha256=digest(content),signer="release")
        return verifier.verify(m,base64.b64encode(key.sign(canonical(m))).decode())
    verify(first,2)
    verify(second,2)
    with pytest.raises(ValueError,match="rollback"): verify(second,1)
    with pytest.raises(ValueError,match="equivocation"): verify(second,2,b"other")
    with pytest.raises(ValueError,match="rollback"):
        verify(SupplyChainVerifier({"release":key.public_key()},path=path),1)


def test_approval_atomic_across_independent_connections(tmp_path):
    path=tmp_path/"approval.db"
    store=ApprovalStore(path)
    coords=dict(tenant="t",agent="a",tool="tool",action="write",resources={"r":"x"},arguments={})
    approval=store.issue(**coords,approver="operator")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results=list(pool.map(lambda _: ApprovalStore(path).consume(approval["token"],**coords)[0],range(16)))
    assert sum(results)==1


@pytest.mark.parametrize("change", ["provider","agent","arguments"])
def test_attestation_binds_full_coordinates(change):
    a=GatewayAttestor(b'z'*32)
    coords=dict(provider="mock",agent="a",arguments={"body":"approved"})
    token=a.issue("t","a","tool","write",{"id":"1"},"v",provider="mock",arguments=coords["arguments"])
    coords[change]={"body":"changed"} if change=="arguments" else "other"
    ledger=CoverageLedger(a)
    try:
        event=ledger.observe_provider_call(event_id="1",tenant="t",tool="tool",action="write",resources={"id":"1"},attestation=token,**coords)
        assert event["coverage"]=="MISMATCH"
    finally: ledger.close()


def test_coverage_durable_replay_and_event_idempotency(tmp_path):
    a=GatewayAttestor(b'z'*32); path=tmp_path/"coverage.db"
    token=a.issue("t","a","tool","write",{"id":"1"},"v",provider="mock",arguments={})
    coords=dict(provider="mock",tenant="t",agent="a",tool="tool",action="write",resources={"id":"1"},arguments={},attestation=token)
    ledger=CoverageLedger(a,path)
    assert not ledger.report()["complete"]
    original=ledger.observe_provider_call(event_id="1",**coords)
    assert original["coverage"]=="PROTECTED"
    ledger.close()
    restarted=CoverageLedger(a,path)
    try:
        assert restarted.observe_provider_call(event_id="1",**coords)==original
        assert restarted.observe_provider_call(event_id="2",**coords)["coverage"]=="REPLAYED"
        assert not restarted.report()["complete"]
        with pytest.raises(ValueError,match="reused"):
            restarted.observe_provider_call(event_id="1",**{**coords,"arguments":{"changed":True}})
    finally: restarted.close()


def test_fleet_namespace_cannot_collide():
    state=RedisFleetState(None)
    assert state._rev_key("a:b","c")!=state._rev_key("a","b:c")


def test_policy_string_boolean_rejected():
    with pytest.raises(ActionPolicyError): ActionPolicyEngine({"enabled":"false"})
