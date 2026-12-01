from concurrent.futures import ThreadPoolExecutor
import pytest
from interceptor.fleet import InMemoryFleetState,AuditCheckpointSigner,backup_manifest,verify_backup

def test_concurrent_revocation_epochs_are_atomic_and_shared():
    state=InMemoryFleetState()
    with ThreadPoolExecutor(max_workers=8) as pool: values=list(pool.map(lambda _:state.revoke('acme','agent'),range(100)))
    assert sorted(values)==list(range(1,101)) and state.epoch('acme','agent')==100

def test_fencing_rejects_stale_worker_after_new_lease():
    state=InMemoryFleetState(); old=state.acquire_fence('policy'); new=state.acquire_fence('policy')
    assert not state.fence_current('policy',old) and state.fence_current('policy',new)

def test_release_rollback_is_rejected():
    state=InMemoryFleetState(); assert state.accept_release('gateway',3); assert not state.accept_release('gateway',2); assert state.accept_release('gateway',4)

def test_signed_audit_checkpoint_detects_tampering():
    s=AuditCheckpointSigner(b'phase-9-local-checkpoint-secret-32b'); c=s.sign(42,'abc',100); assert s.verify(c)['sequence']==42
    c['body']=c['body'].replace('abc','evil')
    with pytest.raises(ValueError): s.verify(c)

def test_backup_restore_manifest_detects_loss_and_change():
    files={'admin.db':b'a','security.db':b'b','audit.log':b'c'}; manifest=backup_manifest(files); assert verify_backup(files,manifest)
    with pytest.raises(ValueError): verify_backup({**files,'security.db':b'changed'},manifest)
    with pytest.raises(ValueError): verify_backup({'admin.db':b'a'},manifest)

