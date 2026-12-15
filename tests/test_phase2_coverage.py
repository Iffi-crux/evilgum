import pytest
from interceptor.coverage import GatewayAttestor, CoverageLedger

def make(now=1000): return GatewayAttestor(b"phase-2-local-only-secret-32-bytes!!", clock=lambda:now)

def test_signed_gateway_path_is_protected():
    a=make(); resources={"owner":"faseel","repo":"evilgum"}
    token=a.issue("acme","agent","github","issues.read",resources,"p1",provider="mock-github",arguments={})
    event=CoverageLedger(a).observe_provider_call(provider="mock-github",event_id="1",tenant="acme",
        tool="github",action="issues.read",resources=resources,attestation=token,agent="agent",arguments={})
    assert event["coverage"]=="PROTECTED"

def test_direct_provider_call_is_reported_as_bypass():
    e=CoverageLedger(make()).observe_provider_call(provider="mock",event_id="2",tenant="acme",tool="github",
        action="issues.read",resources={"repo":"x"},attestation=None)
    assert e["coverage"]=="BYPASSED"

@pytest.mark.parametrize("change",["tenant","tool","action","resources"])
def test_changed_provider_coordinates_are_not_attributed(change):
    a=make(); base={"tenant":"acme","tool":"github","action":"issues.read","resources":{"repo":"x"}}
    token=a.issue("acme","agent","github","issues.read",{"repo":"x"},"p1")
    if change=="resources": base[change]={"repo":"y"}
    else: base[change]="other"
    e=CoverageLedger(a).observe_provider_call(provider="mock",event_id="3",attestation=token,**base)
    assert e["coverage"]=="MISMATCH"

def test_forged_and_expired_attestations_fail():
    a=make(); token=a.issue("t","a","x","read",{"id":"1"},"p")
    with pytest.raises(ValueError): a.verify(token[:-1]+("A" if token[-1]!="A" else "B"))
    later=GatewayAttestor(a.secret,clock=lambda:2000)
    with pytest.raises(ValueError): later.verify(token)

def test_report_exposes_incomplete_coverage():
    ledger=CoverageLedger(make()); ledger.observe_provider_call(provider="mock",event_id="4",tenant="t",tool="x",action="a",resources={"id":"1"},attestation=None)
    assert not ledger.report()["complete"] and ledger.report()["counts"]["BYPASSED"]==1

