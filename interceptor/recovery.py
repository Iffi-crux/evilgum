"""Offline backup/restore. Stop the sole gateway worker before running.

Backups contain security state, not credentials. Restore only to a new empty
directory; never overwrite live state. A fresh IdP epoch claim is required after
restore so pre-restore credentials cannot silently resume against older state.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
import uuid
import zipfile

from interceptor.audit import AuditLog, _segments
from interceptor.durable_state import SingleWorkerLock

FILES = ("admin.db", "security.db", "audit.log.jsonl")
# Closed audit segments after rotation ("audit.log.jsonl.000001", ...). The active
# file's checkpoint references the latest one, so a restore without them could
# not start. Names are matched exactly: no paths, nothing else from an archive.
SEGMENT_NAME = re.compile(r"audit\.log\.jsonl\.\d{6}")


def initialize(destination):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    if any((destination / name).exists() for name in (*FILES, "recovery.json")):
        raise RuntimeError("Initialization requires a new data directory")
    epoch = str(uuid.uuid4())
    (destination / "recovery.json").write_text(json.dumps({"epoch": epoch, "created": time.time()}))
    return {"epoch": epoch, "instruction": "Include eg_epoch in signed JWTs for this deployment."}


def backup(data_dir, target, policy, pins):
    data_dir, target = Path(data_dir), Path(target)
    lock = SingleWorkerLock(data_dir)
    lock.acquire()
    try:
        # A gateway that stopped without closing its databases (killed, crashed)
        # can leave committed writes in the write-ahead log; fold them into the
        # database files before copying the files' bytes.
        for name in FILES:
            if name.endswith(".db") and (data_dir / name).exists():
                db = sqlite3.connect(data_dir / name, timeout=5)
                try:
                    busy = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
                finally:
                    db.close()
                if busy:
                    raise RuntimeError("Database " + name + " is busy; stop the gateway before a backup")
        payloads = {name: (data_dir / name).read_bytes() for name in FILES}
        for segment in _segments(str(data_dir / "audit.log.jsonl")):
            name = Path(segment).name
            if not SEGMENT_NAME.fullmatch(name):
                raise RuntimeError("Unexpected audit segment name")
            payloads[name] = Path(segment).read_bytes()
        # Verify the whole chain across every segment, not just the active file.
        if not AuditLog.verify_chain(str(data_dir / "audit.log.jsonl"))["ok"]:
            raise RuntimeError("Audit integrity check failed")
        payloads["config.yaml"] = Path(policy).read_bytes()
        payloads["mcp-lock.json"] = Path(pins).read_bytes()
        segments = any(SEGMENT_NAME.fullmatch(name) for name in payloads)
        manifest = {"format": 2 if segments else 1, "created": time.time(), "sha256": {
            name: hashlib.sha256(value).hexdigest() for name, value in payloads.items()}}
        with zipfile.ZipFile(target, "x", zipfile.ZIP_DEFLATED) as archive:
            for name, value in payloads.items():
                archive.writestr(name, value)
            archive.writestr("manifest.json", json.dumps(manifest))
        return manifest
    finally:
        lock.close()


def restore(source, destination):
    destination = Path(destination)
    if destination.exists() and any(destination.iterdir()):
        raise RuntimeError("Restore destination must be empty")
    required = set(FILES) | {"config.yaml", "mcp-lock.json"}
    with zipfile.ZipFile(source) as archive:
        listed = archive.namelist()
        segments = {name for name in listed if SEGMENT_NAME.fullmatch(name)}
        names = required | segments
        if set(listed) != names | {"manifest.json"} or len(listed) != len(names)+1:
            raise ValueError("Unexpected or duplicate archive entries")
        manifest = json.loads(archive.read("manifest.json"))
        # Format 1: no rotated segments. Format 2: carries them.
        if (manifest.get("format") not in (1, 2) or (manifest.get("format") == 1 and segments)
                or set(manifest.get("sha256", {})) != names):
            raise ValueError("Unsupported manifest")
        payloads = {name: archive.read(name) for name in names}
        for name, value in payloads.items():
            if hashlib.sha256(value).hexdigest() != manifest["sha256"][name]:
                raise ValueError("Backup checksum mismatch")
    destination.mkdir(parents=True, exist_ok=True)
    for name, value in payloads.items():
        (destination / name).write_bytes(value)
    # A restore must start: prove the restored chain is whole before handing it over.
    if not AuditLog.verify_chain(str(destination / "audit.log.jsonl"))["ok"]:
        raise RuntimeError("Restored audit chain is incomplete or altered")
    epoch = str(uuid.uuid4())
    (destination / "recovery.json").write_text(json.dumps({"epoch": epoch, "restored_at": time.time()}))
    return {"epoch": epoch, "instruction": "Issue fresh-session JWTs with eg_epoch equal to this value."}


def release_quarantine(data_dir, pins, tool, approved_hash):
    """Explicit offline approval; never called by the running gateway."""
    lock = SingleWorkerLock(data_dir)
    lock.acquire()
    try:
        if json.loads(Path(pins).read_text()).get("tools", {}).get(tool) != approved_hash or len(approved_hash) != 64:
            raise ValueError("Reviewed hash does not match the installed pin")
        import sqlite3
        with sqlite3.connect(str(Path(data_dir) / "security.db")) as db:
            db.execute("PRAGMA synchronous=FULL")
            AuditLog(str(Path(data_dir) / "audit.log.jsonl")).append({"outcome":"operator_schema_approval", "tool":tool,"approved_hash":approved_hash})
            db.execute("DELETE FROM quarantine WHERE tool=?", (tool,))
        return {"tool": tool, "instruction": "Restart and complete tools/list discovery before calling."}
    finally:
        lock.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    i = sub.add_parser("init")
    i.add_argument("--data-dir", required=True)
    q = sub.add_parser("release-quarantine")
    q.add_argument("--data-dir", required=True); q.add_argument("--pins", required=True)
    q.add_argument("--tool", required=True); q.add_argument("--approved-hash", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--data-dir", required=True); b.add_argument("--output", required=True)
    b.add_argument("--policy", required=True); b.add_argument("--pins", required=True)
    r = sub.add_parser("restore")
    r.add_argument("--input", required=True); r.add_argument("--destination", required=True)
    args = parser.parse_args()
    if args.action == "init":
        result = initialize(args.data_dir)
    elif args.action == "release-quarantine":
        result = release_quarantine(args.data_dir, args.pins, args.tool, args.approved_hash)
    elif args.action == "backup":
        result = backup(args.data_dir, args.output, args.policy, args.pins)
    else:
        result = restore(args.input, args.destination)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
