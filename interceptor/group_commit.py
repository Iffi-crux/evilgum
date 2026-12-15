"""Group commit for the gateway's SQLite stores.

Concurrent writes to one database file share one transaction and one durable
commit (one fsync of the write-ahead log with synchronous=FULL) instead of one
commit each. Guarantees per write are unchanged:

* run(path, write) returns only after the commit that contains this write
  succeeded, exactly as with a private connection per write;
* each write runs in its own savepoint: if it raises, only its own changes are
  rolled back and only its caller sees the error, while the other writes in the
  batch still commit;
* if the commit itself fails (or SQLite aborts the transaction), no write in the
  batch is reported as successful: every caller gets the error;
* writes from one thread run in the order it submits them (each call waits for
  its own commit), and writes in a batch run one after another on one
  connection, so a write sees every write queued before it.

One writer thread per database file owns a connection while there is work and
closes it after IDLE_SECONDS without any (closing lets SQLite fold the
write-ahead log back into the database file). A writer leaves the registry only
after its connection is closed, so once it is gone nothing of it holds the file
open; a write that arrives while it closes is served by it on a fresh
connection. A write function receives the
connection inside an open transaction and must not commit or roll back itself.

GATEWAY_SQLITE_GROUP_COMMIT=off restores one connection and one commit per
write.
"""
from __future__ import annotations

import atexit
import os
import queue
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable

MAX_BATCH = 64
IDLE_SECONDS = 1.0
BUSY_TIMEOUT = 5.0
SETTING = "GATEWAY_SQLITE_GROUP_COMMIT"

_STOP = object()
_local = threading.local()


class BatchAborted(sqlite3.OperationalError):
    """The shared transaction could not be committed; this write is not durable."""


def enabled() -> bool:
    mode = os.environ.get(SETTING, "on")
    if mode not in {"on", "off"}:
        raise RuntimeError(SETTING + " must be on or off")
    return mode == "on"


def _open(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(Path(path).as_uri() + "?mode=rw", uri=True, timeout=BUSY_TIMEOUT,
                         isolation_level=None, check_same_thread=False)
    try:
        # WAL: one fsync per commit and readers never wait for the writer. If another
        # connection blocks the switch, the file keeps its mode (equally durable).
        try:
            db.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        db.execute("PRAGMA synchronous=FULL")
    except BaseException:
        db.close()
        raise
    return db


def _rollback(db: sqlite3.Connection) -> None:
    try:
        if db.in_transaction:
            db.execute("ROLLBACK")
    except sqlite3.Error:
        pass


def _run_alone(path: str, write: Callable[[sqlite3.Connection], Any]) -> Any:
    db = _open(path)
    try:
        db.execute("BEGIN IMMEDIATE")
        try:
            result = write(db)
        except BaseException:
            _rollback(db)
            raise
        db.execute("COMMIT")
        return result
    finally:
        db.close()


class _Item:
    __slots__ = ("write", "done", "result", "error")

    def __init__(self, write):
        self.write, self.done, self.result, self.error = write, threading.Event(), None, None


class _Writer:
    lock = threading.Lock()
    writers: dict = {}

    def __init__(self, key, path):
        self.key, self.path = key, path
        self.queue: queue.SimpleQueue = queue.SimpleQueue()
        self.db: sqlite3.Connection | None = None
        self.depth = 0
        self.thread = threading.Thread(target=self._loop, name="sqlite-group-commit", daemon=True)
        self.thread.start()

    # -- writer thread -------------------------------------------------------
    def _loop(self):
        _local.writer = self
        try:
            self._serve()
        except BaseException as exc:
            # Never leave a dead writer registered: its queued writes would wait forever.
            with _Writer.lock:
                self._retire()
                pending = self._drain()
            self._fail([item for item in pending if item is not _STOP], exc)
            raise

    def _serve(self):
        stopping = False
        while True:
            try:
                first = self.queue.get_nowait() if stopping else self.queue.get(timeout=IDLE_SECONDS)
            except queue.Empty:
                # Idle, or stopped with every queued write done. Close first and leave
                # the registry second, so a writer that is observable as gone (absent
                # from the registry) never still holds its connection or an unfolded
                # write-ahead log. A write queued while closing reopens the connection.
                self._close()
                with _Writer.lock:
                    done = self.queue.empty()
                    if done:
                        self._retire()
                if done:
                    return
                continue
            batch, item = [], first
            while True:
                if item is _STOP:
                    stopping = True      # finish what is queued, then close and leave
                else:
                    batch.append(item)
                if len(batch) >= MAX_BATCH:
                    break
                try:
                    item = self.queue.get_nowait()
                except queue.Empty:
                    break
            if batch:
                self._commit(batch)

    def _drain(self):
        pending = []
        while True:
            try:
                pending.append(self.queue.get_nowait())
            except queue.Empty:
                return pending

    def _retire(self):
        """Called with the registry lock held, after the connection is closed:
        later writes start a new writer."""
        if _Writer.writers.get(self.key) is self:
            del _Writer.writers[self.key]

    def _close(self):
        if self.db is not None:
            _rollback(self.db)
            try:
                self.db.close()
            finally:
                self.db = None

    def _commit(self, batch):
        try:
            if self.db is None:
                self.db = _open(self.path)
            db = self.db
            db.execute("BEGIN IMMEDIATE")
        except BaseException as exc:
            self._fail(batch, exc)
            return
        try:
            for item in batch:
                db.execute("SAVEPOINT eg_write")
                try:
                    item.result = item.write(db)
                except Exception as exc:
                    item.error = exc
                    if not db.in_transaction:
                        raise BatchAborted("SQLite aborted the shared transaction") from exc
                    db.execute("ROLLBACK TO eg_write")
                db.execute("RELEASE eg_write")
            db.execute("COMMIT")
        except BaseException as exc:
            self._fail(batch, exc)
            return
        for item in batch:
            item.done.set()

    def _fail(self, batch, exc):
        if self.db is not None:
            _rollback(self.db)
            self._close()       # a fresh connection for the next batch
        error = exc if isinstance(exc, BatchAborted) else BatchAborted(
            "Shared commit failed; write not durable: " + type(exc).__name__)
        if error is not exc:
            error.__cause__ = exc
        for item in batch:
            if item.error is None:
                item.error = error
            item.done.set()

    def inline(self, write):
        """A write issued from inside a batch on this file: a nested savepoint,
        made durable by the enclosing batch's commit."""
        db = self.db
        self.depth += 1
        name = "eg_nested_%d" % self.depth
        try:
            db.execute("SAVEPOINT " + name)
            try:
                result = write(db)
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK TO " + name)
                    db.execute("RELEASE " + name)
                raise
            db.execute("RELEASE " + name)
            return result
        finally:
            self.depth -= 1


_resolved: dict = {}


def _key(path: str):
    resolved = _resolved.get(path)
    if resolved is None:
        resolved = str(Path(path).resolve())
        if len(_resolved) < 4096:
            _resolved[path] = resolved
    info = os.stat(resolved)        # a replaced file gets its own writer
    return (resolved, info.st_dev, info.st_ino), resolved


def run(path, write: Callable[[sqlite3.Connection], Any]) -> Any:
    """Run write(connection) inside a durable transaction on the SQLite file at
    path and return its result once the transaction is committed."""
    if not enabled():
        return _run_alone(str(Path(path).resolve()), write)
    key, resolved = _key(str(path))
    current = getattr(_local, "writer", None)
    if current is not None:
        if current.key == key and current.db is not None and current.db.in_transaction:
            return current.inline(write)
        if current.key == key:
            raise RuntimeError("group commit re-entered outside a batch")
    item = _Item(write)
    with _Writer.lock:
        writer = _Writer.writers.get(key)
        if writer is None:
            writer = _Writer.writers[key] = _Writer(key, resolved)
        writer.queue.put(item)
    item.done.wait()
    if item.error is not None:
        raise item.error
    return item.result


def close_all(timeout: float = 5.0) -> None:
    """Finish queued writes, close every writer connection and stop the threads.
    A stopped writer serves what is queued until its queue is empty, closes its
    connection and only then leaves the registry."""
    with _Writer.lock:
        writers = list(_Writer.writers.values())
        for writer in writers:
            writer.queue.put(_STOP)
    for writer in writers:
        if writer.thread is not threading.current_thread():
            writer.thread.join(timeout)


atexit.register(close_all)
