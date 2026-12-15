import json
import os

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from interceptor.audit import AuditLog
from interceptor.audit_governance import AuditGovernance, ImmutableEvidenceStore, S3ObjectLockEvidenceStore, canonical
from tests.conftest import make_token


def governance(tmp_path, *, sink=True, clock=lambda: 1000):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    key = Ed25519PrivateKey.generate()
    store = ImmutableEvidenceStore(tmp_path / "evidence", clock=clock) if sink else None
    service = AuditGovernance(log, key, "audit-key-1", 30, sink=store, clock=clock)
    return log, key, store, service


def test_signed_tenant_export_is_filtered_verifiable_and_retained(tmp_path):
    log, key, store, service = governance(tmp_path)
    log.append({"tenant": "acme", "outcome": "allow", "agent": "a"})
    log.append({"tenant": "other", "outcome": "deny", "detail": "FOREIGN-CANARY"})
    log.append({"tenant": "acme", "outcome": "deny", "agent": "b"})
    envelope = service.export("acme")
    payload = AuditGovernance.verify(envelope, key.public_key())
    assert [r["event"]["outcome"] for r in payload["records"]] == ["allow", "deny"]
    assert payload["source"]["ok"] and payload["source"]["records"] == 3
    assert payload["retain_until"] == 1000 + 30 * 86400
    assert b"FOREIGN-CANARY" not in canonical(envelope)
    evidence = store.directory / (envelope["evidence_id"] + ".json")
    assert evidence.exists()
    if os.name != "nt":
        assert evidence.stat().st_mode & 0o777 == 0o600


def test_export_pagination_and_outcome_filter_are_stable(tmp_path):
    log, key, _, service = governance(tmp_path, sink=False)
    for index in range(8):
        log.append({"tenant": "acme", "outcome": "allow" if index % 2 else "deny", "index": index})
    first = AuditGovernance.verify(service.export("acme", limit=2, outcomes=["allow"]), key.public_key())
    second = AuditGovernance.verify(service.export(
        "acme", after_seq=first["next_after_seq"], limit=2, outcomes=["allow"]), key.public_key())
    assert [x["event"]["index"] for x in first["records"]] == [1, 3]
    assert [x["event"]["index"] for x in second["records"]] == [5, 7]


def test_tampered_chain_and_evidence_reuse_fail_closed(tmp_path):
    log, key, _, service = governance(tmp_path)
    log.append({"tenant": "acme", "outcome": "allow"})
    envelope = service.export("acme")
    with pytest.raises(FileExistsError):
        service.export("acme")
    altered = dict(envelope)
    # Always change the first character (it is "A" for about 1 in 64 signatures).
    altered["signature"] = ("B" if altered["signature"][0] == "A" else "A") + altered["signature"][1:]
    with pytest.raises(Exception):
        AuditGovernance.verify(altered, key.public_key())
    path = tmp_path / "audit.jsonl"
    record = json.loads(path.read_text()); record["event"]["outcome"] = "deny"
    path.write_text(json.dumps(record) + "\n")
    with pytest.raises(RuntimeError, match="integrity"):
        service.export("acme")


@pytest.mark.asyncio
async def test_operator_export_uses_authenticated_tenant_and_rejects_tenant_input(build, tmp_path):
    log, key, _, service = governance(tmp_path, sink=False)
    log.append({"tenant": "other", "outcome": "allow", "detail": "FOREIGN-CANARY"})
    log.append({"tenant": "acme", "outcome": "deny_rbac", "agent": "worker"})
    app, _, _, private_key = build(audit=log, audit_governance=service)
    token = make_token(private_key, sub="operator", scopes="mcp.admin", tenant="acme")
    headers = {"Authorization": "Bearer " + token}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/admin/security/audit/export", headers=headers,
                                     json={"outcomes": ["deny_rbac"], "limit": 10})
        injected = await client.post("/admin/security/audit/export", headers=headers,
                                     json={"tenant": "other"})
    assert response.status_code == 200 and injected.status_code == 400
    payload = AuditGovernance.verify(response.json(), key.public_key())
    assert payload["tenant"] == "acme"
    assert [r["event"]["outcome"] for r in payload["records"]] == ["deny_rbac"]
    assert "FOREIGN-CANARY" not in response.text


@pytest.mark.asyncio
async def test_evidence_sink_failure_returns_503_without_export(build, tmp_path):
    class BrokenSink:
        def put(self, *args): raise OSError("synthetic immutable sink outage")
    log, key, _, service = governance(tmp_path, sink=False)
    service.sink = BrokenSink()
    app, _, _, private_key = build(audit=log, audit_governance=service)
    token = make_token(private_key, sub="operator", scopes="mcp.admin", tenant="acme")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/admin/security/audit/export",
            headers={"Authorization": "Bearer " + token}, json={})
    assert response.status_code == 503
    assert "payload" not in response.text


def test_s3_sink_requires_and_verifies_compliance_object_lock():
    class S3:
        def __init__(self): self.put = None
        def put_object(self, **kwargs): self.put = kwargs
        def head_object(self, **kwargs):
            return {"ServerSideEncryption": "AES256", "ObjectLockMode": "COMPLIANCE",
                    "ObjectLockRetainUntilDate": self.put["ObjectLockRetainUntilDate"]}
    client = S3(); sink = S3ObjectLockEvidenceStore("audit-bucket", client=client)
    sink.put("one.json", b"{}", 2000)
    assert client.put["Bucket"] == "audit-bucket"
    assert client.put["Key"] == "audit/one.json"
    assert client.put["ObjectLockMode"] == "COMPLIANCE"
    assert client.put["ServerSideEncryption"] == "AES256"


def test_s3_sink_fails_when_object_lock_cannot_be_proven():
    class S3:
        def put_object(self, **kwargs): pass
        def head_object(self, **kwargs): return {"ServerSideEncryption": "AES256"}
    with pytest.raises(RuntimeError, match="retention verification"):
        S3ObjectLockEvidenceStore("audit-bucket", client=S3()).put("one.json", b"{}", 2000)
