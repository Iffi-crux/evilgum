"""Regression tests for the group-commit writer shutdown race.

A writer used to leave the registry (`_Writer.writers`) before it closed its
SQLite connection. In that window an observer saw the writer gone while the
connection, and with it the write-ahead log file, was still open: the cause of
the intermittent failure of test_idle_writer_closes_its_connection under load.

These tests do not depend on timing. They stop the writer thread at the exact
moment it removes itself from the registry and check, from the test thread,
what an outside observer can see at that moment.
"""
import os
import sqlite3
import threading

import pytest

from interceptor import group_commit

HANG_GUARD = 10.0   # seconds; only bounds a hung test, never decides the result


@pytest.fixture(autouse=True)
def _writers():
    yield
    group_commit.close_all()


def _table(path):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE t(k TEXT PRIMARY KEY, v INTEGER)")
    db.commit()
    db.close()


def _rows(path):
    db = sqlite3.connect(path)
    try:
        return dict(db.execute("SELECT k,v FROM t"))
    finally:
        db.close()


def _pause_at_retire(monkeypatch):
    """Hold the writer thread right after it has left the registry."""
    retired, observed, seen = threading.Event(), threading.Event(), []
    real = group_commit._Writer._retire

    def retire(self):
        real(self)
        if group_commit._Writer.writers.get(self.key) is not self and not seen:
            seen.append(self)
            retired.set()
            observed.wait(HANG_GUARD)
    monkeypatch.setattr(group_commit._Writer, "_retire", retire)
    return retired, observed, seen


def _assert_gone_means_closed(path, retired, observed, seen):
    try:
        assert retired.wait(HANG_GUARD), "writer never left the registry"
        writer = seen[0]
        assert group_commit._Writer.writers == {}            # observable as gone ...
        assert writer.db is None                             # ... so its connection is closed
        assert not os.path.exists(str(path) + "-wal")        # and the log is folded in
    finally:
        observed.set()
    writer.thread.join(HANG_GUARD)
    assert not writer.thread.is_alive()


def test_idle_writer_closes_its_connection_before_leaving_the_registry(tmp_path, monkeypatch):
    monkeypatch.setattr(group_commit, "IDLE_SECONDS", 0.05)
    retired, observed, seen = _pause_at_retire(monkeypatch)
    path = tmp_path / "s.db"
    _table(path)
    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('a',1)"))
    _assert_gone_means_closed(path, retired, observed, seen)
    assert _rows(path) == {"a": 1}


def test_stopped_writer_closes_its_connection_before_leaving_the_registry(tmp_path, monkeypatch):
    monkeypatch.setattr(group_commit, "IDLE_SECONDS", 3600)   # only close_all ends this writer
    retired, observed, seen = _pause_at_retire(monkeypatch)
    path = tmp_path / "s.db"
    _table(path)
    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('a',1)"))
    closer = threading.Thread(target=group_commit.close_all)
    closer.start()
    try:
        _assert_gone_means_closed(path, retired, observed, seen)
    finally:
        closer.join(HANG_GUARD)
    assert not closer.is_alive()
    assert _rows(path) == {"a": 1}


class _SignallingLock:
    """The registry lock, signalling when a chosen thread releases it."""

    def __init__(self, lock):
        self.lock, self.thread, self.released = lock, None, threading.Event()

    def __enter__(self):
        return self.lock.__enter__()

    def __exit__(self, *exc):
        result = self.lock.__exit__(*exc)
        if threading.current_thread() is self.thread:
            self.released.set()
        return result


def test_write_submitted_while_the_idle_writer_closes_is_committed(tmp_path, monkeypatch):
    monkeypatch.setattr(group_commit, "IDLE_SECONDS", 0.05)
    lock = _SignallingLock(group_commit._Writer.lock)
    monkeypatch.setattr(group_commit._Writer, "lock", lock)
    path = tmp_path / "s.db"
    _table(path)
    results, real_close = [], group_commit._Writer._close

    def late_write():
        results.append(group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('late',2)")
                                        and "late"))
    late = threading.Thread(target=late_write)
    lock.thread, started = late, threading.Event()

    def close(self):
        # The first idle close: submit a write and let run() hand it over (it
        # releases the registry lock once queued) before the connection closes.
        if self.db is not None and late.ident is None:   # only the writer thread closes
            late.start()
            started.set()
            assert lock.released.wait(HANG_GUARD)
        real_close(self)
    monkeypatch.setattr(group_commit._Writer, "_close", close)

    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('a',1)"))
    assert started.wait(HANG_GUARD), "the idle writer never closed"
    late.join(HANG_GUARD)
    assert not late.is_alive()
    assert results == ["late"]
    assert _rows(path) == {"a": 1, "late": 2}
    group_commit.close_all()
    assert group_commit._Writer.writers == {}
    assert not os.path.exists(str(path) + "-wal")
