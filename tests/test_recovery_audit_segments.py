"""Backup and restore must carry rotated audit segments, or a restored gateway
cannot start (its active file's checkpoint references the latest segment)."""
import json
import sqlite3
import zipfile

import pytest

from interceptor.audit import AuditLog, _segments
from interceptor.durable_state import DurableState
from interceptor.recovery import backup, initialize, restore


def _source(tmp_path, records=40):
    source = tmp_path / "original"; source.mkdir()
    initialize(source)
    DurableState(source / "security.db").mark("session")
    with sqlite3.connect(source / "admin.db") as db:
        db.execute("CREATE TABLE roles (id TEXT)")
    log = AuditLog(str(source / "audit.log.jsonl"), segment_max_bytes=600)  # force rotation
    for i in range(records):
        log.append({"outcome": "allow", "n": i})
    policy, pins = tmp_path / "policy.yaml", tmp_path / "pins.json"
    policy.write_text("security: {}\n"); pins.write_text('{"tools":{}}')
    return source, policy, pins


def test_rotated_log_backs_up_and_restores_whole(tmp_path):
    source, policy, pins = _source(tmp_path)
    segments = _segments(str(source / "audit.log.jsonl"))
    assert len(segments) >= 2, "the test must actually rotate"
    bundle = tmp_path / "backup.zip"
    manifest = backup(source, bundle, policy, pins)
    assert manifest["format"] == 2
    assert {f"audit.log.jsonl.{i:06d}" for i in range(1, len(segments) + 1)} <= set(manifest["sha256"])
    target = tmp_path / "restored"
    restore(bundle, target)
    assert len(_segments(str(target / "audit.log.jsonl"))) == len(segments)
    assert AuditLog.verify_chain(str(target / "audit.log.jsonl"))["ok"]


def _rewrite(bundle, out, drop=None, add=None):
    with zipfile.ZipFile(bundle) as src, zipfile.ZipFile(out, "w") as dst:
        manifest = json.loads(src.read("manifest.json"))
        for name in src.namelist():
            if name in ("manifest.json", drop):
                continue
            dst.writestr(name, src.read(name))
        if drop:
            manifest["sha256"].pop(drop)
        if add:
            dst.writestr(add, b"x"); manifest["sha256"][add] = __import__("hashlib").sha256(b"x").hexdigest()
        dst.writestr("manifest.json", json.dumps(manifest))


@pytest.mark.parametrize("missing", ["audit.log.jsonl.000001", "audit.log.jsonl.000002"])
def test_restore_missing_a_segment_is_refused(tmp_path, missing):
    # Dropping the oldest segment must be caught too, not only a middle one.
    source, policy, pins = _source(tmp_path)
    bundle = tmp_path / "backup.zip"; backup(source, bundle, policy, pins)
    broken = tmp_path / "broken.zip"; _rewrite(bundle, broken, drop=missing)
    with pytest.raises(RuntimeError, match="audit chain"):
        restore(broken, tmp_path / "restored")


def test_full_chain_check_detects_deleted_oldest_history(tmp_path):
    source, _, _ = _source(tmp_path)
    log_path = str(source / "audit.log.jsonl")
    assert AuditLog.verify_chain(log_path)["ok"]
    import os
    os.remove(log_path + ".000001")
    assert not AuditLog.verify_chain(log_path)["ok"]


@pytest.mark.parametrize("name", ["../escape.000001", "audit.log.jsonl.1", "evil/audit.log.jsonl.000009", "notes.txt"])
def test_archive_with_unexpected_or_path_names_is_refused(tmp_path, name):
    source, policy, pins = _source(tmp_path)
    bundle = tmp_path / "backup.zip"; backup(source, bundle, policy, pins)
    crafted = tmp_path / "crafted.zip"; _rewrite(bundle, crafted, add=name)
    with pytest.raises(ValueError):
        restore(crafted, tmp_path / "restored")
    assert not (tmp_path / "escape.000001").exists()


def test_unrotated_backup_keeps_format_1(tmp_path):
    source, policy, pins = _source(tmp_path, records=1)
    assert _segments(str(source / "audit.log.jsonl")) == []
    bundle = tmp_path / "backup.zip"
    assert backup(source, bundle, policy, pins)["format"] == 1
    restore(bundle, tmp_path / "restored")
