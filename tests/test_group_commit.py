"""Group commit for SQLite stores: concurrency, isolation, durability, ordering."""
import os
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from interceptor import group_commit
from interceptor.call_graph import CallGraph
from interceptor.inventory import InventoryStore
from interceptor.outcomes import OutcomeLedger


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


def _parallel(count, work):
    errors, barrier = [], threading.Barrier(count)

    def run(i):
        barrier.wait()
        try:
            work(i)
        except Exception as exc:   # pragma: no cover - reported below
            errors.append(exc)
    threads = [threading.Thread(target=run, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return errors


def test_concurrent_writes_share_commits_and_all_land(tmp_path):
    path = tmp_path / "s.db"
    _table(path)
    commits = []
    real = group_commit._Writer._commit

    def counting(self, batch):
        commits.append(len(batch))
        return real(self, batch)
    group_commit._Writer._commit = counting
    try:
        errors = _parallel(48, lambda i: group_commit.run(
            path, lambda db: db.execute("INSERT INTO t VALUES(?,?)", ("k%d" % i, i))))
    finally:
        group_commit._Writer._commit = real
    assert errors == []
    assert _rows(path) == {"k%d" % i: i for i in range(48)}
    assert sum(commits) == 48 and len(commits) < 48     # some commits carried several writes


def test_failing_write_rolls_back_alone_and_raises_only_to_its_caller(tmp_path):
    path = tmp_path / "s.db"
    _table(path)
    results = {}

    def work(i):
        def write(db):
            db.execute("INSERT INTO t VALUES(?,?)", ("k%d" % i, i))
            if i % 3 == 0:
                raise ValueError("refused %d" % i)
            return i
        try:
            results[i] = group_commit.run(path, write)
        except ValueError as exc:
            results[i] = str(exc)
    assert _parallel(30, work) == []
    for i in range(30):
        assert results[i] == ("refused %d" % i if i % 3 == 0 else i)
    assert _rows(path) == {"k%d" % i: i for i in range(30) if i % 3}


def test_constraint_error_is_isolated_and_values_returned(tmp_path):
    path = tmp_path / "s.db"
    _table(path)
    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('a',1)"))
    with pytest.raises(sqlite3.IntegrityError):
        group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('a',2)"))
    assert group_commit.run(path, lambda db: db.execute("SELECT v FROM t WHERE k='a'").fetchone()[0]) == 1


def test_commit_failure_fails_every_write_in_the_batch(tmp_path):
    path = tmp_path / "s.db"
    _table(path)
    gate, release = threading.Event(), threading.Event()

    def slow(db):            # holds the writer so the next writes queue into one batch
        gate.set()
        release.wait(5)
        db.execute("INSERT INTO t VALUES('first',0)")
    holder = threading.Thread(target=lambda: group_commit.run(path, slow))
    holder.start()
    assert gate.wait(5)
    writer = next(iter(group_commit._Writer.writers.values()))
    outcome = {}

    def queued(i):
        try:
            group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES(?,?)", ("q%d" % i, i)))
            outcome[i] = "ok"
        except group_commit.BatchAborted:
            outcome[i] = "aborted"
    workers = [threading.Thread(target=queued, args=(i,)) for i in range(5)]
    for w in workers:
        w.start()
    deadline = time.time() + 5
    while writer.queue.qsize() < 5 and time.time() < deadline:
        time.sleep(0.01)
    # The running batch keeps its own handle; the queued batch gets a connection
    # whose COMMIT fails like a disk error.
    writer.db = FailingCommitProxy(writer.db)
    release.set()
    holder.join(5)
    for w in workers:
        w.join(5)
    assert outcome == {i: "aborted" for i in range(5)}
    assert set(_rows(path)) == {"first"}
    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('after',1)"))
    assert set(_rows(path)) == {"first", "after"}


class FailingCommitProxy:
    def __init__(self, db):
        self._db = db

    @property
    def in_transaction(self):
        return self._db.in_transaction

    def execute(self, sql, *args):
        if sql == "COMMIT":
            raise sqlite3.OperationalError("disk I/O error")
        return self._db.execute(sql, *args)

    def close(self):
        self._db.close()


def test_write_is_visible_to_a_new_connection_when_run_returns(tmp_path):
    path = tmp_path / "s.db"
    _table(path)
    for i in range(20):
        group_commit.run(path, lambda db, i=i: db.execute("INSERT INTO t VALUES(?,?)", ("k%d" % i, i)))
        assert _rows(path)["k%d" % i] == i


def test_nested_write_on_the_same_file_runs_in_the_batch(tmp_path):
    path = tmp_path / "s.db"
    _table(path)

    def outer(db):
        db.execute("INSERT INTO t VALUES('outer',1)")
        with pytest.raises(ValueError):
            group_commit.run(path, lambda inner: (inner.execute("INSERT INTO t VALUES('bad',9)"),
                                                  (_ for _ in ()).throw(ValueError("x"))))
        group_commit.run(path, lambda inner: inner.execute("INSERT INTO t VALUES('inner',2)"))
        return "done"
    assert group_commit.run(path, outer) == "done"
    assert _rows(path) == {"outer": 1, "inner": 2}


def test_off_switch_uses_one_commit_per_write(tmp_path, monkeypatch):
    path = tmp_path / "s.db"
    _table(path)
    monkeypatch.setenv(group_commit.SETTING, "off")
    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('a',1)"))
    with pytest.raises(ValueError):
        group_commit.run(path, lambda db: (db.execute("INSERT INTO t VALUES('b',2)"),
                                           (_ for _ in ()).throw(ValueError("x"))))
    assert group_commit._Writer.writers == {}
    assert _rows(path) == {"a": 1}
    monkeypatch.setenv(group_commit.SETTING, "maybe")
    with pytest.raises(RuntimeError):
        group_commit.run(path, lambda db: None)


def test_replaced_file_gets_its_own_writer(tmp_path):
    path = tmp_path / "s.db"
    _table(path)
    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('old',1)"))
    group_commit.close_all()
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(str(path) + suffix):
            os.remove(str(path) + suffix)
    _table(path)
    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('new',2)"))
    assert _rows(path) == {"new": 2}


def test_idle_writer_closes_its_connection(tmp_path, monkeypatch):
    monkeypatch.setattr(group_commit, "IDLE_SECONDS", 0.05)
    path = tmp_path / "s.db"
    _table(path)
    group_commit.run(path, lambda db: db.execute("INSERT INTO t VALUES('a',1)"))
    deadline = time.time() + 5
    while group_commit._Writer.writers and time.time() < deadline:
        time.sleep(0.02)
    assert group_commit._Writer.writers == {}
    assert not os.path.exists(str(path) + "-wal")      # last close folded the log in


def test_committed_writes_survive_a_killed_process(tmp_path):
    path = tmp_path / "s.db"
    _table(path)
    code = (
        "import os,sys,threading\n"
        "from interceptor import group_commit\n"
        "p=sys.argv[1]\n"
        "def w(i): group_commit.run(p, lambda db: db.execute('INSERT INTO t VALUES(?,?)',('k%d'%i,i)))\n"
        "ts=[threading.Thread(target=w,args=(i,)) for i in range(40)]\n"
        "[t.start() for t in ts]; [t.join() for t in ts]\n"
        "print('committed', flush=True)\n"
        "os._exit(9)\n")      # no clean close: the log may still hold the writes
    env = dict(os.environ, PYTHONPATH=os.getcwd())
    out = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True, text=True, env=env, timeout=60)
    assert "committed" in out.stdout, out.stderr
    assert _rows(path) == {"k%d" % i: i for i in range(40)}


def test_call_graph_chains_stay_valid_under_parallel_appends(tmp_path):
    graph = CallGraph(tmp_path / "security.db", Ed25519PrivateKey.generate(), "k1")
    intents = [str(uuid.uuid4()) for _ in range(8)]

    def lineage(i):
        intent = intents[i % 8]
        identity = graph.append(intent, "t1", "identity", {"n": i})
        graph.append(intent, "t1", "policy", {"n": i}, [identity])
    assert _parallel(32, lineage) == []
    for intent in intents:
        events = graph._events("t1", intent)
        assert len(events) == 8
        previous = "0" * 64
        for event in events:                 # each event links to the one committed before it
            assert event["previous_hash"] == previous
            previous = event["event_hash"]


def test_inventory_sequences_are_unique_under_parallel_requests(tmp_path):
    store = InventoryStore(tmp_path / "inventory.db")
    events = []

    def request(i):
        who = SimpleNamespace(tenant_id="t1", agent_id="a%d" % (i % 4), session_id="s%d" % i)
        event = store.begin(who, method="tools/call", tool="read_file", provider="up", mode="enforce")
        store.dispatch(event)
        store.complete(event, dispatched=True, failed=False)
        events.append(event)
    assert _parallel(40, request) == []
    assert sorted(seq for _, seq in events) == list(range(1, 41))
    page = store.query("t1", "events", limit=200)
    assert {item["status"] for item in page["items"]} == {"RESPONSE_RETURNED"}
    with sqlite3.connect(tmp_path / "inventory.db") as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    with pytest.raises(RuntimeError):            # a state mismatch still raises to its caller
        store.dispatch(events[0])


def test_outcome_ledger_transitions_under_group_commit(tmp_path):
    ledger = OutcomeLedger(tmp_path / "security.db")
    ids = [str(uuid.uuid4()) for _ in range(20)]
    assert _parallel(20, lambda i: ledger.intend(ids[i], "t1", "{}")) == []
    results = {}
    assert _parallel(20, lambda i: results.__setitem__(i, ledger.apply("e%d" % i, ids[i], "ACCEPTED"))) == []
    assert set(results.values()) == {"ACCEPTED"}
    assert ledger.apply("e0", ids[0], "ACCEPTED") == "DUPLICATE"
    assert ledger.apply("e0", ids[0], "COMPLETED") == "CONFLICT"
    assert ledger.apply("x", "missing", "ACCEPTED") == "ORPHAN"
    assert ledger.apply("y", ids[1], "INTENDED") == "INVALID_TRANSITION"
    assert ledger.get(ids[1])["state"] == "ACCEPTED"
    with pytest.raises(sqlite3.IntegrityError):
        ledger.intend(ids[0], "t1", "{}")
