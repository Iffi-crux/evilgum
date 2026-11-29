"""Audit log: group commit, fsync/write failure handling, torn-tail detection,
segment rotation with checkpoints, and startup verification cost."""
import asyncio
import json
import os
import threading
import time

import pytest

from interceptor import audit as audit_mod
from interceptor.audit import AuditIntegrityError, AuditLog, AuditUnavailable


@pytest.fixture(autouse=True)
def _fresh_cache():
    audit_mod._VERIFIED.clear()
    yield
    audit_mod._VERIFIED.clear()


def _slow_fsync(monkeypatch, delay=0.005):
    calls = []
    real = os.fsync

    def fsync(fd):
        calls.append(fd)
        time.sleep(delay)
        real(fd)
    monkeypatch.setattr(audit_mod.os, "fsync", fsync)
    return calls


# ---- group commit -------------------------------------------------------------

def test_concurrent_durable_appends_share_fsyncs_and_each_waits_for_its_own(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    calls = _slow_fsync(monkeypatch)
    returned = []

    def worker(i):
        for j in range(10):
            digest = log.append({"outcome": "allow", "w": i, "j": j})
            returned.append((digest, log._synced_seq))     # durability seen on return
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert AuditLog.verify(str(tmp_path / "a.jsonl"))["records"] == 160
    seq_of = {json.loads(line)["hash"]: json.loads(line)["seq"] for line in open(tmp_path / "a.jsonl")}
    assert all(synced >= seq_of[digest] for digest, synced in returned)   # each waited for its own commit
    assert len(calls) < 160


@pytest.mark.asyncio
async def test_async_appends_group_commit_off_the_event_loop(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    calls = _slow_fsync(monkeypatch, 0.01)
    started = time.perf_counter()
    await asyncio.gather(*(log.append_async({"outcome": "forward_intent", "i": i}) for i in range(200)))
    elapsed = time.perf_counter() - started
    assert len(calls) < 40 and elapsed < 200 * 0.01 / 4
    assert log._synced_seq == 199
    assert AuditLog.verify(str(tmp_path / "a.jsonl"))["records"] == 200


@pytest.mark.asyncio
async def test_durable_async_append_does_not_return_before_its_fsync(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    gate = threading.Event()
    real = os.fsync
    monkeypatch.setattr(audit_mod.os, "fsync", lambda fd: (gate.wait(5), real(fd)))
    task = asyncio.ensure_future(log.append_async({"outcome": "forward_intent"}))
    await asyncio.sleep(0.05)
    assert not task.done()                      # still waiting for its own commit
    gate.set()
    await task
    assert log._synced_seq == 0


def test_deferred_appends_are_committed_by_the_group_commit_thread(tmp_path):
    log = AuditLog(str(tmp_path / "a.jsonl"), group_commit_interval=0.01)
    for i in range(20):
        log.append({"outcome": "deny_rbac", "i": i}, durable=False)
    assert AuditLog.verify(str(tmp_path / "a.jsonl"))["records"] == 20     # written immediately
    deadline = time.time() + 2
    while log._synced_seq < 19 and time.time() < deadline:
        time.sleep(0.01)
    assert log._synced_seq == 19
    log.close()


def test_group_commit_throughput(tmp_path):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    started = time.perf_counter()
    threads = [threading.Thread(target=lambda: [log.append({"outcome": "allow"}) for _ in range(50)])
               for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert time.perf_counter() - started < 20
    assert AuditLog.verify(str(tmp_path / "a.jsonl"))["records"] == 400


# ---- failures -----------------------------------------------------------------

def test_fsync_failure_fails_closed_without_forking_the_chain(tmp_path, monkeypatch):
    path = str(tmp_path / "a.jsonl")
    log = AuditLog(path)
    log.append({"outcome": "allow", "n": 1})
    monkeypatch.setattr(audit_mod.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(5, "EIO")))
    with pytest.raises(AuditUnavailable):
        log.append({"outcome": "forward_intent", "n": 2})
    monkeypatch.undo()
    with pytest.raises(AuditUnavailable):
        log.append({"outcome": "allow", "n": 3})           # nothing more is written
    assert AuditLog.verify(path) == {**AuditLog.verify(path), "ok": True, "records": 2}
    # A fresh log (restart) resumes from what is on disk; the chain stays linear.
    reopened = AuditLog(path)
    reopened.append({"outcome": "allow", "n": 4})
    assert AuditLog.verify(path)["ok"] and AuditLog.verify(path)["records"] == 3
    # recover() does the same in place.
    log.recover()
    log.append({"outcome": "allow", "n": 5})
    assert AuditLog.verify(path)["records"] == 4


def test_write_failure_truncates_the_partial_record_and_fails_closed(tmp_path):
    path = str(tmp_path / "a.jsonl")
    log = AuditLog(path)
    log.append({"outcome": "allow"})
    fh = log._open()

    class Broken:
        def write(self, data):
            fh.write(data[:10])
            raise OSError(28, "ENOSPC")

        def fileno(self):
            return fh.fileno()
    log._fh = Broken()
    with pytest.raises(AuditUnavailable):
        log.append({"outcome": "forward_intent"})
    log._fh = fh
    assert AuditLog.verify(path)["ok"] and AuditLog.verify(path)["records"] == 1
    with pytest.raises(AuditUnavailable):
        log.append({"outcome": "allow"})
    log.recover()
    log.append({"outcome": "allow"})
    assert AuditLog.verify(path)["records"] == 2


def test_torn_final_line_is_an_integrity_condition_not_an_exception(tmp_path):
    path = str(tmp_path / "a.jsonl")
    log = AuditLog(path)
    for i in range(3):
        log.append({"outcome": "allow", "i": i})
    log.close()
    with open(path, "ab") as f:
        f.write(b'{"seq":3,"ts":1.0,"prev":"ab')          # crash mid-write
    report = AuditLog.verify(path)
    assert report["ok"] is False and report["torn_tail"] is True
    assert report["reason"] == "torn final record" and report["broken_at_line"] == 4
    with pytest.raises(AuditIntegrityError) as err:
        AuditLog(path)
    assert err.value.report["torn_tail"]
    repaired = AuditLog.repair_torn_tail(path)
    assert repaired["removed_bytes"] > 0 and os.path.exists(repaired["side_file"])
    v = AuditLog.verify(path)
    assert v["ok"] and v["records"] == 4
    last = json.loads(open(path).read().splitlines()[-1])
    assert last["event"]["outcome"] == "audit_torn_tail_repaired"


def test_malformed_middle_line_is_reported_and_never_repaired(tmp_path):
    path = str(tmp_path / "a.jsonl")
    log = AuditLog(path)
    for i in range(3):
        log.append({"outcome": "allow", "i": i})
    lines = open(path).read().splitlines()
    lines[1] = lines[1][:20]
    open(path, "w").write("\n".join(lines) + "\n")
    report = AuditLog.verify(path)
    assert report["ok"] is False and not report.get("torn_tail") and report["broken_at_line"] == 2
    with pytest.raises(AuditIntegrityError):
        AuditLog.repair_torn_tail(path)


def test_complete_last_record_without_newline_is_terminated_before_appending(tmp_path):
    path = str(tmp_path / "a.jsonl")
    AuditLog(path).append({"outcome": "allow"})
    data = open(path, "rb").read()
    open(path, "wb").write(data.rstrip(b"\n"))
    log = AuditLog(path)
    log.append({"outcome": "allow"})
    assert AuditLog.verify(path)["ok"] and AuditLog.verify(path)["records"] == 2


# ---- rotation -----------------------------------------------------------------

def _rotated(tmp_path, n=60, **kw):
    path = str(tmp_path / "audit.log.jsonl")
    log = AuditLog(path, segment_max_bytes=2048, **kw)
    for i in range(n):
        log.append({"outcome": "allow", "tenant": "t1", "i": i})
    return path, log


def test_chain_continues_across_segments(tmp_path):
    path, log = _rotated(tmp_path)
    segments = audit_mod._segments(path)
    assert len(segments) >= 3
    full = AuditLog.verify_chain(path)
    assert full["ok"] and full["segments"] == len(segments)
    records = log.snapshot()["records"]
    assert [r["seq"] for r in records] == list(range(len(records)))
    assert sum(1 for r in records if r["event"]["outcome"] == "allow") == 60
    first = json.loads(open(path).readline())
    assert first["event"]["outcome"] == "audit_checkpoint" and first["event"]["segment"] == os.path.basename(segments[-1])
    # The active file alone verifies from its checkpoint; a restart continues.
    assert AuditLog.verify(path)["ok"]
    AuditLog(path, segment_max_bytes=2048).append({"outcome": "after_restart"})
    assert AuditLog.verify_chain(path)["ok"]


def test_tampering_with_any_closed_segment_is_detected(tmp_path):
    path, log = _rotated(tmp_path)
    segments = audit_mod._segments(path)
    old = segments[0]
    text = open(old).read()
    open(old, "w").write(text.replace('"i":1,', '"i":7,', 1))
    assert not AuditLog.verify_chain(path)["ok"]
    with pytest.raises(RuntimeError):
        log.snapshot()
    # The latest closed segment is checked at startup by digest.
    latest = segments[-1]
    open(latest, "a").write("\n")
    with pytest.raises(AuditIntegrityError):
        AuditLog(path)


def test_deleted_segment_or_replaced_active_file_is_detected(tmp_path):
    path, _ = _rotated(tmp_path)
    segments = audit_mod._segments(path)
    os.remove(segments[1])
    assert not AuditLog.verify_chain(path)["ok"]
    path2, _ = _rotated(tmp_path / "b")
    os.remove(path2)
    fake = AuditLog(str(tmp_path / "b" / "scratch.jsonl"), segment_max_bytes=0)
    fake.append({"outcome": "allow"})
    os.replace(str(tmp_path / "b" / "scratch.jsonl"), path2)      # genesis chain over rotated history
    with pytest.raises(AuditIntegrityError):
        AuditLog(path2)
    os.remove(path2)
    with pytest.raises(AuditIntegrityError):                       # active file missing entirely
        AuditLog(path2)


def test_signed_checkpoints_reject_forgery_without_the_key(tmp_path):
    key = b"k" * 32
    path, _ = _rotated(tmp_path, checkpoint_key=key)
    assert AuditLog.verify_chain(path, checkpoint_key=key)["ok"]
    AuditLog(path, checkpoint_key=key)
    with pytest.raises(AuditIntegrityError):
        AuditLog(path, checkpoint_key=b"x" * 32)
    assert not AuditLog.verify_chain(path, checkpoint_key=b"x" * 32)["ok"]


def test_interrupted_rotation_is_completed_at_startup(tmp_path):
    path, log = _rotated(tmp_path)
    log.close()
    segment = audit_mod._segments(path)[-1]
    # Simulate a crash after renaming the active file away but before
    # installing the new one: restore the pre-rotation layout plus ".next".
    os.replace(path, path + ".next")
    AuditLog(path)
    assert AuditLog.verify_chain(path)["ok"] and os.path.exists(segment)


# ---- startup cost -------------------------------------------------------------

def _fill(path, n, **kw):
    log = AuditLog(path, **kw)
    for i in range(n):
        log.append({"outcome": "allow", "tenant": "acme", "agent": "agent-1", "i": i}, durable=False)
    log.close()


def test_startup_verifies_only_since_the_last_checkpoint(tmp_path):
    unrotated, rotated = str(tmp_path / "u.jsonl"), str(tmp_path / "r.jsonl")
    _fill(unrotated, 30_000, segment_max_bytes=0)
    _fill(rotated, 30_000, segment_max_bytes=256 * 1024)
    audit_mod._VERIFIED.clear()
    started = time.perf_counter()
    AuditLog(unrotated, segment_max_bytes=0)
    full = time.perf_counter() - started
    started = time.perf_counter()
    AuditLog(rotated, segment_max_bytes=256 * 1024)
    since_checkpoint = time.perf_counter() - started
    assert since_checkpoint < full / 3 and since_checkpoint < 0.5, (full, since_checkpoint)
    assert AuditLog.verify_chain(rotated)["records"] > 30_000


def test_second_open_of_an_unchanged_file_skips_record_verification(tmp_path):
    path = str(tmp_path / "u.jsonl")
    _fill(path, 20_000, segment_max_bytes=0)
    audit_mod._VERIFIED.clear()
    started = time.perf_counter()
    AuditLog(path, segment_max_bytes=0)
    first = time.perf_counter() - started
    started = time.perf_counter()
    AuditLog(path, segment_max_bytes=0)
    second = time.perf_counter() - started
    assert second < first / 3, (first, second)
    # Any change to the bytes forces full verification (tampering still caught).
    text = open(path).read()
    open(path, "w").write(text.replace('"i":5,', '"i":6,', 1))
    with pytest.raises(AuditIntegrityError):
        AuditLog(path, segment_max_bytes=0)
