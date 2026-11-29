"""
Tamper-evident audit log (MCP08, API-inventory / compliance).

Every security decision is appended as a hash-chained JSONL record:

    hash_n = SHA256( hash_{n-1} || seq || ts || canonical(event) )

Each entry commits to the preceding hash. Verification detects internal edits,
gaps and reordering. This unkeyed local chain cannot prove completeness or detect
suffix truncation / an entirely rewritten chain without a trusted external head.
Ship checkpoints to independently protected storage for that stronger guarantee.

Production requires a durable forward-intent append before upstream execution.

Durability (group commit). Every record is written to the OS immediately, in
chain order, through one persistent file handle. A durable append returns only
after an fsync that covers its own record; concurrent durable appends (threads,
or coroutines using append_async, which fsyncs on a worker thread) share one
fsync. append(event) is durable by default, exactly as before; durable=False
returns after the write and leaves the fsync to a background group commit
within group_commit_interval.

Failure handling. If a write or fsync fails, the log fails closed: every
waiter whose record is not known durable and every later append raises
AuditUnavailable. The in-memory chain is never advanced past what was written,
and nothing more is written after a failure, so it cannot fork from disk; a new
AuditLog (or recover()) re-verifies the file and resumes from what is on disk.
A torn final line (a crash mid-write) is reported by verification as the
integrity condition "torn final record" instead of raising, and startup refuses
to append after it until an operator runs repair_torn_tail(), which keeps the
removed bytes in a side file and records the repair in the chain.

Rotation. When the active file reaches segment_max_bytes it is closed (fsynced)
and renamed to "<path>.NNNNNN"; the new active file starts with an
"audit_checkpoint" record that continues the chain (its prev is the last hash
of the closed segment) and commits to the closed segment's SHA-256, size,
record count and head, optionally HMAC'd with AUDIT_CHECKPOINT_KEY_FILE.
Startup verifies only the active segment plus the latest closed segment's
digest and link; verify_chain() and snapshot() verify every segment.
"""
from __future__ import annotations

import asyncio
import glob
import hashlib
import hmac
import json
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional

GENESIS = "0" * 64
CHECKPOINT = "audit_checkpoint"
DEFAULT_SEGMENT_MAX_BYTES = 16 * 1024 * 1024
DEFAULT_GROUP_COMMIT_INTERVAL = 0.02
_SEGMENT_RE = re.compile(r"\.(\d{6})$")
# (realpath, key digest) -> (size, sha256, report, segments) of the last successful verification in
# this process; a byte-identical file is not re-verified record by record.
_VERIFIED: Dict[str, tuple] = {}
_VERIFIED_LOCK = threading.Lock()


def _forget_verified(path: str) -> None:
    real = os.path.realpath(path)
    with _VERIFIED_LOCK:
        for key in [k for k in _VERIFIED if k[0] == real]:
            del _VERIFIED[key]


class AuditIntegrityError(RuntimeError):
    """The audit chain on disk does not verify; appending is refused."""
    def __init__(self, message: str, report: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.report = report or {}


class AuditUnavailable(RuntimeError):
    """A write or fsync failed; the log refuses appends until recovered."""


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _digest(prev: str, seq: int, ts: float, event: Any) -> str:
    return hashlib.sha256((prev + str(seq) + repr(ts) + _canonical(event)).encode("utf-8")).hexdigest()


def _checkpoint_mac(key: bytes, event: Dict[str, Any]) -> str:
    body = {k: v for k, v in event.items() if k != "mac"}
    return hmac.new(key, _canonical(body).encode("utf-8"), hashlib.sha256).hexdigest()


def _segments(path: str) -> List[str]:
    found = [p for p in glob.glob(glob.escape(path) + ".[0-9][0-9][0-9][0-9][0-9][0-9]")
             if _SEGMENT_RE.search(p)]
    return sorted(found)


def _file_sha256(path: str) -> tuple:
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
            size += len(block)
    return h, size


def _fsync_dir(path: str) -> None:
    if os.name == "nt":
        return
    fd = os.open(os.path.dirname(os.path.abspath(path)) or ".", os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _load_key(key) -> Optional[bytes]:
    if key is None:
        key_file = os.environ.get("AUDIT_CHECKPOINT_KEY_FILE")
        if not key_file:
            return None
        with open(key_file, "rb") as f:
            key = f.read().strip()
    if isinstance(key, str):
        key = key.encode("utf-8")
    if len(key) < 16:
        raise ValueError("audit checkpoint key must be at least 16 bytes")
    return key


class AuditLog:
    def __init__(self, path: str = "data/audit.log.jsonl",
                 forward: Optional[Callable[[Dict[str, Any]], None]] = None, *,
                 segment_max_bytes: Optional[int] = None, checkpoint_key=None,
                 group_commit_interval: float = DEFAULT_GROUP_COMMIT_INTERVAL):
        self.path = path
        self.forward = forward                 # optional SIEM sink
        if segment_max_bytes is None:
            segment_max_bytes = int(os.environ.get("AUDIT_SEGMENT_MAX_BYTES", DEFAULT_SEGMENT_MAX_BYTES))
        self.segment_max_bytes = segment_max_bytes          # <= 0 disables rotation
        self.checkpoint_key = _load_key(checkpoint_key)
        self.group_commit_interval = group_commit_interval
        self._lock = threading.RLock()                      # chain order and writes
        self._sync_cv = threading.Condition(threading.Lock())   # group commit state
        self._syncing = False
        self._failed: Optional[BaseException] = None
        self._fh = None
        self._flusher = None
        self._closed = threading.Event()
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self._resume()

    # ---- startup ----
    def _resume(self):
        self._recover_rotation()
        report = self._verify_active()
        if not report["ok"]:
            raise AuditIntegrityError("Audit integrity check failed; refusing to append: %s"
                                      % report.get("reason"), report)
        self._prev, self._seq = report["head"], report["next_seq"]
        self._hash, self._size = report.pop("_sha"), report.pop("_size")
        self._written_seq = self._synced_seq = self._seq - 1
        self._needs_newline = report.pop("_needs_newline", False)

    def _recover_rotation(self):
        """Finish or discard a rotation interrupted by a crash."""
        pending = self.path + ".next"
        if not os.path.exists(pending):
            return
        if os.path.exists(self.path):
            os.remove(pending)                  # crashed before the old segment was renamed
        else:
            os.replace(pending, self.path)      # crashed between the two renames
            _fsync_dir(self.path)

    def _verify_active(self) -> Dict[str, Any]:
        segments = _segments(self.path)
        if not os.path.exists(self.path):
            if segments:
                return {"ok": False, "reason": "active segment missing after rotation", "records": 0}
            return {"ok": True, "records": 0, "head": GENESIS, "next_seq": 0,
                    "_sha": hashlib.sha256(), "_size": 0}
        sha, size = _file_sha256(self.path)
        key = (os.path.realpath(self.path),
               hashlib.sha256(self.checkpoint_key).hexdigest() if self.checkpoint_key else None)
        with _VERIFIED_LOCK:
            cached = _VERIFIED.get(key)
        if cached and cached[0] == size and cached[1] == sha.hexdigest() and cached[3] == len(segments):
            report = dict(cached[2])
        else:
            with open(self.path, "r", encoding="utf-8", newline="") as f:
                report = self.verify_lines(f)
            if report["ok"]:
                report = self._check_link(report, segments)
            if report["ok"]:
                with _VERIFIED_LOCK:
                    _VERIFIED[key] = (size, sha.hexdigest(), dict(report), len(segments))
        report["_sha"], report["_size"] = sha, size
        if report["ok"] and size:
            with open(self.path, "rb") as f:
                f.seek(size - 1)
                report["_needs_newline"] = f.read(1) != b"\n"
        return report

    def _check_link(self, report: Dict[str, Any], segments: List[str]) -> Dict[str, Any]:
        """The active segment must continue the latest closed segment."""
        checkpoint = report.get("checkpoint")
        if not segments:
            if checkpoint is not None:
                return {**report, "ok": False, "reason": "checkpoint references a missing segment"}
            return report
        if checkpoint is None:
            return {**report, "ok": False, "reason": "closed segments exist but the active file does not continue them"}
        problem = self._checkpoint_problem(checkpoint, segments[-1])
        if problem:
            return {**report, "ok": False, "broken_at_line": 1, "reason": problem}
        return report

    def _checkpoint_problem(self, checkpoint: Dict[str, Any], segment: str) -> Optional[str]:
        event = checkpoint["event"]
        if event.get("segment") != os.path.basename(segment):
            return "checkpoint references a different segment"
        try:
            sha, size = _file_sha256(segment)
        except FileNotFoundError:
            return "checkpoint references a missing segment"
        if sha.hexdigest() != event.get("segment_sha256") or size != event.get("segment_bytes"):
            return "closed segment altered (digest mismatch)"
        if event.get("segment_head") != checkpoint["prev"] or event.get("next_seq") != checkpoint["seq"]:
            return "checkpoint does not continue the closed segment"
        if self.checkpoint_key is not None:
            if not hmac.compare_digest(str(event.get("mac", "")), _checkpoint_mac(self.checkpoint_key, event)):
                return "checkpoint signature invalid"
        return None

    # ---- appends ----
    def append(self, event: Dict[str, Any], *, durable: bool = True) -> str:
        """Append one record. durable=True (default) returns only once an fsync
        covers it; durable=False returns after the write (fsync by group commit)."""
        digest, seq, record = self._write(event)
        if durable:
            self._commit(seq)
        else:
            self._ensure_flusher()
        self._forward(record)
        return digest

    async def append_async(self, event: Dict[str, Any], *, durable: bool = True) -> str:
        """append() for event-loop callers: the write is immediate and in order,
        the fsync runs on a worker thread and is shared with concurrent appends.
        A durable caller resumes only once its own record is durable."""
        digest, seq, record = self._write(event)
        if durable:
            await asyncio.to_thread(self._commit, seq)
        else:
            self._ensure_flusher()
        self._forward(record)
        return digest

    def flush(self) -> None:
        """Make every written record durable."""
        self._commit(self._written_seq)

    def _forward(self, record):
        if self.forward:
            try:
                self.forward(record)
            except Exception:
                pass

    def _open(self):
        if self._fh is None:
            self._fh = open(self.path, "ab", buffering=0)
            if self._needs_newline:
                # A complete last record without its newline (crash between the
                # two bytes); terminate it so the next record starts a line.
                self._fh.write(b"\n")
                os.fsync(self._fh.fileno())
                self._hash.update(b"\n")
                self._size += 1
                self._needs_newline = False
        return self._fh

    def _write(self, event: Dict[str, Any]):
        with self._lock:
            if self._failed is not None:
                raise AuditUnavailable("Audit log unavailable after a storage failure") from self._failed
            if self._closed.is_set():
                raise AuditUnavailable("Audit log closed")
            if self.segment_max_bytes > 0 and self._size >= self.segment_max_bytes:
                self._rotate()
            record = self._record(event)
            self._emit(record)
            return record["hash"], record["seq"], record

    def _record(self, event):
        ts = time.time()
        seq = self._seq
        return {"seq": seq, "ts": ts, "prev": self._prev, "hash": _digest(self._prev, seq, ts, event), "event": event}

    def _emit(self, record):
        """Write one record; advance the chain only after the write succeeded."""
        data = (_canonical(record) + "\n").encode("utf-8")
        fh = self._open()
        offset = self._size
        try:
            written = fh.write(data)
            if written != len(data):
                raise OSError("short audit write")
        except BaseException as exc:
            try:
                os.ftruncate(fh.fileno(), offset)      # repair: drop the partial record
            except Exception:
                pass                                   # a torn tail is detected at startup
            self._fail(exc)
            raise AuditUnavailable("Audit write failed") from exc
        self._hash.update(data)
        self._size += len(data)
        self._prev, self._seq = record["hash"], record["seq"] + 1
        self._written_seq = record["seq"]

    def _fail(self, exc: BaseException):
        with self._sync_cv:
            if self._failed is None:
                self._failed = exc
            self._sync_cv.notify_all()

    def _commit(self, seq: int) -> None:
        """Group commit: return once an fsync covering record seq succeeded."""
        while True:
            with self._sync_cv:
                while True:
                    if self._synced_seq >= seq:
                        return
                    if self._failed is not None:
                        raise AuditUnavailable("Audit fsync failed; record durability unknown") from self._failed
                    if not self._syncing:
                        break
                    self._sync_cv.wait()
                self._syncing = True
                fh, target = self._fh, self._written_seq     # consistent: rotation holds this lock
            try:
                if fh is not None:
                    os.fsync(fh.fileno())
            except BaseException as exc:
                with self._sync_cv:
                    self._syncing = False
                    if self._failed is None:
                        self._failed = exc
                    self._sync_cv.notify_all()
                raise AuditUnavailable("Audit fsync failed; record durability unknown") from exc
            with self._sync_cv:
                self._syncing = False
                self._synced_seq = max(self._synced_seq, target)
                self._sync_cv.notify_all()

    def _ensure_flusher(self):
        if self._flusher is not None or self.group_commit_interval <= 0:
            if self.group_commit_interval <= 0:
                self.flush()
            return
        with self._sync_cv:
            if self._flusher is None:
                self._flusher = threading.Thread(target=self._flush_loop, name="audit-group-commit", daemon=True)
                self._flusher.start()

    def _flush_loop(self):
        while not self._closed.wait(self.group_commit_interval):
            if self._failed is not None:
                return
            if self._written_seq > self._synced_seq:
                try:
                    self._commit(self._written_seq)
                except Exception:
                    return

    # ---- rotation ----
    def _rotate(self):
        """Close the active segment and start a new one with a checkpoint.
        Called with self._lock held; excludes concurrent fsyncs."""
        with self._sync_cv:
            while self._syncing:
                self._sync_cv.wait()
            self._syncing = True
        try:
            fh = self._open()
            os.fsync(fh.fileno())
            existing = _segments(self.path)
            index = int(_SEGMENT_RE.search(existing[-1]).group(1)) + 1 if existing else 1
            segment = "%s.%06d" % (self.path, index)
            event = {"outcome": CHECKPOINT, "segment": os.path.basename(segment), "segment_index": index,
                     "segment_sha256": self._hash.hexdigest(), "segment_bytes": self._size,
                     "segment_head": self._prev, "next_seq": self._seq}
            if self.checkpoint_key is not None:
                event["mac"] = _checkpoint_mac(self.checkpoint_key, event)
            record = self._record(event)
            data = (_canonical(record) + "\n").encode("utf-8")
            pending = self.path + ".next"
            with open(pending, "wb") as nxt:
                nxt.write(data)
                nxt.flush()
                os.fsync(nxt.fileno())
            fh.close()
            self._fh = None
            os.replace(self.path, segment)
            os.replace(pending, self.path)
            _fsync_dir(self.path)
            self._fh = open(self.path, "ab", buffering=0)
            self._hash, self._size = hashlib.sha256(data), len(data)
            self._prev, self._seq = record["hash"], record["seq"] + 1
            with self._sync_cv:
                self._written_seq = self._synced_seq = record["seq"]
        except BaseException as exc:
            self._fail(exc)
            raise AuditUnavailable("Audit rotation failed") from exc
        finally:
            with self._sync_cv:
                self._syncing = False
                self._sync_cv.notify_all()

    # ---- lifecycle ----
    def recover(self) -> None:
        """After a storage failure: drop the handle, re-verify the file on disk
        and resume the chain from it. Raises AuditIntegrityError if it does not
        verify (for example a torn final record)."""
        with self._lock:
            self._close_handle()
            with self._sync_cv:
                self._failed = None
                self._syncing = False
            _forget_verified(self.path)
            self._resume()

    def close(self) -> None:
        with self._lock:
            if self._failed is None and self._fh is not None:
                try:
                    self.flush()
                except Exception:
                    pass
            self._closed.set()
            self._close_handle()

    def _close_handle(self):
        if self._fh is not None:
            try:
                self._fh.close()
            except Exception:
                pass
            self._fh = None

    @classmethod
    def repair_torn_tail(cls, path: str, **kwargs) -> Dict[str, Any]:
        """Operator action after a crash left a torn final record: move the torn
        bytes to "<path>.torn-<ts>", truncate to the last complete record and
        append an "audit_torn_tail_repaired" record with their digest. Any other
        integrity failure is refused."""
        with open(path, "r", encoding="utf-8", newline="") as f:
            report = cls.verify_lines(f)
        if report["ok"] or not report.get("torn_tail"):
            raise AuditIntegrityError("No torn final record to repair", report)
        with open(path, "rb") as f:
            data = f.read()
        cut = data.rstrip(b"\n").rfind(b"\n") + 1
        torn = data[cut:]
        side = "%s.torn-%d" % (path, int(time.time()))
        with open(side, "wb") as f:
            f.write(torn)
            os.fsync(f.fileno())
        with open(path, "r+b") as f:
            f.truncate(cut)
            os.fsync(f.fileno())
        _forget_verified(path)
        log = cls(path, **kwargs)
        log.append({"outcome": "audit_torn_tail_repaired", "removed_bytes": len(torn),
                    "removed_sha256": hashlib.sha256(torn).hexdigest(), "side_file": os.path.basename(side)})
        log.close()
        return {"removed_bytes": len(torn), "side_file": side}

    # ---- reads ----
    def snapshot(self) -> Dict[str, Any]:
        """Return a verified point-in-time copy of every segment while blocking
        concurrent appends."""
        with self._lock:
            files = _segments(self.path) + [self.path]
            contents = []
            for name in files:
                try:
                    with open(name, "r", encoding="utf-8", newline="") as source:
                        contents.append((name, source.readlines()))
                except FileNotFoundError:
                    if name != self.path:
                        raise RuntimeError("Audit integrity check failed; export refused")
            verification = self._verify_files(contents)
            if not verification["ok"]:
                raise RuntimeError("Audit integrity check failed; export refused")
            records = [json.loads(line) for _, lines in contents for line in lines if line.strip()]
            return {"verification": verification, "records": records}

    @classmethod
    def verify_chain(cls, path: str, checkpoint_key=None) -> Dict[str, Any]:
        """Verify every closed segment and the active file as one chain,
        including each checkpoint's digest of the segment it closes."""
        segments = _segments(path)
        # The whole chain must be present: segments numbered 1..n with no gap, and
        # the oldest file starting at the genesis record. Without this, deleting the
        # oldest segments leaves a chain that still verifies from a later checkpoint.
        numbers = [int(_SEGMENT_RE.search(name).group(1)) for name in segments]
        if numbers != list(range(1, len(numbers) + 1)):
            return {"ok": False, "reason": "audit segments missing or out of order", "records": 0}
        contents = []
        for name in segments + [path]:
            if name == path and not os.path.exists(name):
                continue
            with open(name, "r", encoding="utf-8", newline="") as f:
                contents.append((name, f.readlines()))
        if contents:
            first = next((line for line in contents[0][1] if line.strip()), None)
            try:
                first_seq = json.loads(first)["seq"] if first is not None else 0
            except (ValueError, KeyError, TypeError):
                first_seq = None
            if first_seq is not None and first_seq != 0:
                return {"ok": False, "file": os.path.basename(contents[0][0]), "broken_at_line": 1,
                        "reason": "audit history before this segment is missing", "records": 0}
        verifier = cls.__new__(cls)
        verifier.checkpoint_key = _load_key(checkpoint_key)
        return verifier._verify_files(contents)

    def _verify_files(self, contents) -> Dict[str, Any]:
        start, total = None, 0
        previous = None
        for index, (name, lines) in enumerate(contents):
            report = self.verify_lines(lines, start=start)
            if not report["ok"]:
                return {**report, "file": os.path.basename(name), "records": total + report.get("records", 0)}
            if index > 0:
                first = next((json.loads(line) for line in lines if line.strip()), None)
                if first is None or first["event"].get("outcome") != CHECKPOINT:
                    return {"ok": False, "file": os.path.basename(name), "broken_at_line": 1,
                            "reason": "segment does not start with a checkpoint", "records": total}
                problem = self._checkpoint_problem(first, previous)
                if problem:
                    return {"ok": False, "file": os.path.basename(name), "broken_at_line": 1,
                            "reason": problem, "records": total}
            total += report["records"]
            start = (report["next_seq"], report["head"])
            previous = name
        head = start[1] if start else GENESIS
        return {"ok": True, "records": total, "head": head, "segments": max(0, len(contents) - 1)}

    @staticmethod
    def verify(path: str) -> Dict[str, Any]:
        """Recompute the chain of one file (the active segment by default; a
        leading checkpoint continues a rotated chain); report the first break."""
        with open(path, "r", encoding="utf-8", newline="") as f:
            return AuditLog.verify_lines(f)

    @staticmethod
    def verify_lines(lines, start=None) -> Dict[str, Any]:
        """Verify exactly the supplied snapshot; shared by operational reports.

        start=(seq, prev) continues a chain verified elsewhere; without it the
        chain starts at genesis or at a leading checkpoint record. Malformed
        lines never raise: a broken final line without its newline is reported
        as {"torn_tail": True, "reason": "torn final record"}."""
        prev, count = (GENESIS, 0) if start is None else (start[1], 0)
        expected = 0 if start is None else start[0]
        checkpoint = None
        pending = None
        for lineno, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line:
                continue
            if pending is not None:
                return {"ok": False, "broken_at_line": pending[0], "reason": "malformed record",
                        "records": count, "head": prev}
            try:
                rec = json.loads(line)
                seq, ts, event, rec_prev, rec_hash = rec["seq"], rec["ts"], rec["event"], rec["prev"], rec["hash"]
                if type(seq) is not int or not isinstance(ts, (int, float)) or not isinstance(rec_hash, str):
                    raise ValueError("bad field types")
            except (ValueError, KeyError, TypeError):
                pending = (lineno, raw.endswith("\n"))
                continue
            if count == 0 and start is None and seq != 0:
                if not (isinstance(event, dict) and event.get("outcome") == CHECKPOINT
                        and event.get("next_seq") == seq and event.get("segment_head") == rec_prev):
                    return {"ok": False, "broken_at_line": lineno, "reason": "sequence mismatch",
                            "records": count, "head": prev}
                prev, expected, checkpoint = rec_prev, seq, rec
            if seq != expected:
                return {"ok": False, "broken_at_line": lineno, "reason": "sequence mismatch",
                        "records": count, "head": prev}
            if rec_prev != prev:
                return {"ok": False, "broken_at_line": lineno, "reason": "prev-hash mismatch",
                        "records": count, "head": prev}
            if _digest(prev, seq, ts, event) != rec_hash:
                return {"ok": False, "broken_at_line": lineno, "reason": "hash mismatch (record altered)",
                        "records": count, "head": prev}
            prev = rec_hash
            count += 1
            expected += 1
        if pending is not None:
            lineno, had_newline = pending
            return {"ok": False, "broken_at_line": lineno, "torn_tail": not had_newline,
                    "reason": "malformed final record" if had_newline else "torn final record",
                    "records": count, "head": prev, "next_seq": expected}
        report = {"ok": True, "records": count, "head": prev, "next_seq": expected}
        if checkpoint is not None:
            report["checkpoint"] = checkpoint
        return report
