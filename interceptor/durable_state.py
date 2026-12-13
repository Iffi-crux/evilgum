"""Single-worker, durable security state for the supported production profile.

Hot-path design:
  * a sink check queries only the sink's own fingerprints through the
    (scope, fp, source) index plus two indexed probes (saturation marker, any
    value at all); it never loads a session's whole fingerprint set;
  * a per-scope row (taint_scopes) keeps the value count and last activity, so
    a capture never runs COUNT(*) and idle sessions can be pruned cheaply;
  * async callers run SQLite on one dedicated thread with a persistent
    connection (one connection per thread; writes still use BEGIN IMMEDIATE),
    so the single event loop never blocks on disk I/O.
"""
import asyncio
import functools
import logging
import sqlite3
import threading
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from interceptor.taint import _LOOKUP_CHUNK, _SATURATED, TaintEngine, TaintLevel, TaintLookup

logger = logging.getLogger("gateway.durable_state")

# Durable per-session bound on stored source fingerprints. Past it the session
# is saturated: every later sink call that carries any data is denied.
MAX_SCOPE_VALUES = 1_000_000
# Sessions idle longer than this (no taint read or write) may be pruned. It
# must cover the longest token lifetime plus a margin.
DEFAULT_RETENTION_SECONDS = 86_400
# Activity is persisted at most this often per session; pruning adds it as a
# margin so a session active within the retention window is never pruned.
TOUCH_INTERVAL_SECONDS = 300.0
# The durable engine prunes idle sessions in the background this often.
PRUNE_INTERVAL_SECONDS = 600.0


class DurableState:
    def __init__(self, path, *, touch_interval=TOUCH_INTERVAL_SECONDS):
        self.path = str(path)
        self.touch_interval = float(touch_interval)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._connections = []
        self._connections_lock = threading.Lock()
        self._executor = None
        self._executor_lock = threading.Lock()
        self._touched = {}                      # scope -> wall time of last persisted activity
        self._touched_lock = threading.Lock()
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS tainted (scope TEXT PRIMARY KEY)")
            db.execute("CREATE TABLE IF NOT EXISTS quarantine (tool TEXT PRIMARY KEY)")
        self._migrate_taint_values()
        self._migrate_scopes()

    def _migrate_taint_values(self):
        """Ensure taint_values(scope, fp, source). Idempotent. Rows written before
        provenance existed keep source NULL (unknown), which never satisfies a
        flow exception. One value may be recorded once per source tool."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            columns = [row[1] for row in db.execute("PRAGMA table_info(taint_values)")]
            if not columns:
                db.execute("CREATE TABLE taint_values (scope TEXT NOT NULL, fp TEXT NOT NULL, source TEXT)")
            elif "source" not in columns:
                # The old primary key (scope, fp) would drop a second source of
                # the same value, so the table is rebuilt rather than altered.
                db.execute("CREATE TABLE taint_values_v2 (scope TEXT NOT NULL, fp TEXT NOT NULL, source TEXT)")
                db.execute("INSERT INTO taint_values_v2 (scope, fp, source) SELECT scope, fp, NULL FROM taint_values")
                db.execute("DROP TABLE taint_values")
                db.execute("ALTER TABLE taint_values_v2 RENAME TO taint_values")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS taint_values_unique "
                       "ON taint_values (scope, fp, ifnull(source, ''))")

    def _migrate_scopes(self):
        """Per-scope count and activity rows, created once from existing data.
        Sessions that predate the table start their retention window now."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='taint_scopes'").fetchone()
            if not exists:
                db.execute("CREATE TABLE taint_scopes (scope TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0, "
                           "last_seen REAL NOT NULL)")
                now = time.time()
                db.execute("INSERT INTO taint_scopes (scope, n, last_seen) "
                           "SELECT scope, COUNT(*), ? FROM taint_values GROUP BY scope", (now,))
                db.execute("INSERT OR IGNORE INTO taint_scopes (scope, n, last_seen) "
                           "SELECT scope, 0, ? FROM tainted", (now,))
            db.execute("CREATE INDEX IF NOT EXISTS taint_scopes_last_seen ON taint_scopes (last_seen)")

    # ---- connections ----
    def _connection(self):
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self.path, timeout=5)
            db.execute("PRAGMA synchronous=FULL")
            self._local.db = db
            with self._connections_lock:
                self._connections.append(db)
        return db

    @contextmanager
    def connect(self):
        """This thread's persistent connection, inside one transaction that
        commits on success and rolls back on error. Not re-entrant."""
        db = self._connection()
        if db.in_transaction:            # never inherit a half-open transaction
            db.rollback()
        with db:
            yield db

    def executor(self):
        """The single dedicated SQLite thread used by async callers."""
        with self._executor_lock:
            if self._executor is None:
                self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="durable-state")
            return self._executor

    async def run(self, fn, *args, **kwargs):
        """Run a blocking state method on the dedicated thread, in call order."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self.executor(), functools.partial(fn, *args, **kwargs))

    def close(self):
        with self._executor_lock:
            executor, self._executor = self._executor, None
        if executor is not None:
            executor.shutdown(wait=True)
        with self._connections_lock:
            connections, self._connections = self._connections, []
        for db in connections:
            try:
                db.close()
            except Exception:
                pass
        self._local = threading.local()

    # ---- activity ----
    def touch(self, scope, now=None):
        """Record session activity; persisted at most once per touch_interval."""
        now = time.time() if now is None else now
        with self._touched_lock:
            last = self._touched.get(scope)
            if last is not None and now - last < self.touch_interval:
                return
            self._touched[scope] = now
            if len(self._touched) > 200_000:
                self._touched = {k: v for k, v in self._touched.items() if now - v < self.touch_interval}
        with self.connect() as db:
            db.execute("UPDATE taint_scopes SET last_seen=max(last_seen, ?) WHERE scope=?", (now, scope))

    def _note_written(self, scope, now):
        with self._touched_lock:
            self._touched[scope] = now

    # ---- value taint ----
    def add_values(self, scope, fingerprints, limit=MAX_SCOPE_VALUES, source=None):
        """Persist fingerprints with their source tool atomically; saturate instead
        of dropping any. source=None records unknown provenance."""
        fingerprints = set(fingerprints)
        source = source or None
        now = time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT n FROM taint_scopes WHERE scope=?", (scope,)).fetchone()
            count = row[0] if row else 0
            if count + len(fingerprints) > limit:
                fingerprints = {_SATURATED}
            before = db.total_changes
            db.executemany("INSERT OR IGNORE INTO taint_values (scope, fp, source) VALUES (?, ?, ?)",
                           [(scope, fp, source) for fp in fingerprints])
            added = db.total_changes - before
            db.execute("INSERT INTO taint_scopes (scope, n, last_seen) VALUES (?, ?, ?) ON CONFLICT(scope) "
                       "DO UPDATE SET n=n+excluded.n, last_seen=max(last_seen, excluded.last_seen)",
                       (scope, added, now))
        self._note_written(scope, now)

    def count(self, scope):
        """Stored rows of a scope, from its count row."""
        with self.connect() as db:
            row = db.execute("SELECT n FROM taint_scopes WHERE scope=?", (scope,)).fetchone()
        return row[0] if row else 0

    def lookup(self, scope, fingerprints):
        """Indexed membership query for the given fingerprints only.

        Returns TaintLookup(saturated, nonempty, found, sources); sources maps
        each found fingerprint to its recorded source tools (None = unknown
        provenance). Probes and membership rows come from one read snapshot."""
        self.touch(scope)
        fingerprints = sorted(set(fingerprints) - {_SATURATED})
        sources = {}
        with self.connect() as db:
            db.execute("BEGIN")
            saturated = db.execute("SELECT 1 FROM taint_values WHERE scope=? AND fp=? LIMIT 1",
                                   (scope, _SATURATED)).fetchone() is not None
            nonempty = saturated or db.execute("SELECT 1 FROM taint_values WHERE scope=? LIMIT 1",
                                               (scope,)).fetchone() is not None
            if nonempty:
                for start in range(0, len(fingerprints), _LOOKUP_CHUNK):
                    chunk = fingerprints[start:start + _LOOKUP_CHUNK]
                    rows = db.execute("SELECT fp, source FROM taint_values WHERE scope=? AND fp IN (%s)"
                                      % ",".join("?" * len(chunk)), (scope, *chunk))
                    for fp, source in rows:
                        sources.setdefault(fp, set()).add(source)
        return TaintLookup(saturated, nonempty, set(sources), sources)

    def values(self, scope):
        """Every stored fingerprint of a scope (diagnostics and tests only; the
        sink check uses lookup())."""
        with self.connect() as db:
            return {row[0] for row in db.execute("SELECT DISTINCT fp FROM taint_values WHERE scope=?", (scope,))}

    def value_sources(self, scope, fingerprints):
        """{fp: set of recorded source tools}; None marks unknown provenance."""
        fingerprints = sorted(set(fingerprints))
        out = {fp: set() for fp in fingerprints}
        with self.connect() as db:
            for start in range(0, len(fingerprints), _LOOKUP_CHUNK):
                chunk = fingerprints[start:start + _LOOKUP_CHUNK]
                rows = db.execute("SELECT fp, source FROM taint_values WHERE scope=? AND fp IN (%s)"
                                  % ",".join("?" * len(chunk)), (scope, *chunk))
                for fp, source in rows:
                    out[fp].add(source)
        return {fp: (found or {None}) for fp, found in out.items()}

    # ---- coarse taint and quarantine ----
    def contains(self, scope):
        self.touch(scope)
        with self.connect() as db:
            return db.execute("SELECT 1 FROM tainted WHERE scope=?", (scope,)).fetchone() is not None

    def mark(self, scope):
        now = time.time()
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO tainted VALUES (?)", (scope,))
            db.execute("INSERT INTO taint_scopes (scope, n, last_seen) VALUES (?, 0, ?) ON CONFLICT(scope) "
                       "DO UPDATE SET last_seen=max(last_seen, excluded.last_seen)", (scope, now))
        self._note_written(scope, now)

    def quarantine(self, tool):
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO quarantine VALUES (?)", (tool,))

    def quarantined(self):
        with self.connect() as db:
            return {row[0] for row in db.execute("SELECT tool FROM quarantine")}

    # ---- retention ----
    def prune(self, retention_seconds=DEFAULT_RETENTION_SECONDS, now=None, max_scopes=1000):
        """Delete coarse marks and fingerprints of sessions idle for longer than
        retention_seconds plus the activity persistence interval, so a session
        with any taint read or write inside the window is never pruned (this
        holds across restarts because activity is persisted).

        Each session is removed whole in its own transaction that re-checks its
        idle time, so a session that becomes active during a prune keeps all of
        its state. Quarantine is never pruned. Uses its own connection; run it
        off the event loop (aprune). Returns counts of removed rows."""
        if retention_seconds <= 0:
            raise ValueError("retention must be positive")
        now = time.time() if now is None else now
        cutoff = now - retention_seconds - self.touch_interval
        removed = {"scopes": 0, "values": 0, "marks": 0}
        db = sqlite3.connect(self.path, timeout=30)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA cache_size=-65536")
            candidates = [row[0] for row in db.execute(
                "SELECT scope FROM taint_scopes WHERE last_seen < ? ORDER BY last_seen LIMIT ?",
                (cutoff, max_scopes))]
            for scope in candidates:
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    if db.execute("SELECT 1 FROM taint_scopes WHERE scope=? AND last_seen < ?",
                                  (scope, cutoff)).fetchone() is None:
                        continue
                    removed["values"] += db.execute("DELETE FROM taint_values WHERE scope=?", (scope,)).rowcount
                    removed["marks"] += db.execute("DELETE FROM tainted WHERE scope=?", (scope,)).rowcount
                    db.execute("DELETE FROM taint_scopes WHERE scope=?", (scope,))
                    removed["scopes"] += 1
                with self._touched_lock:
                    self._touched.pop(scope, None)
        finally:
            db.close()
        return removed

    async def aprune(self, retention_seconds=DEFAULT_RETENTION_SECONDS, now=None, max_scopes=1000):
        """prune() on a worker thread, not the decision thread or the loop."""
        return await asyncio.to_thread(self.prune, retention_seconds, now, max_scopes)


class DurableTaintEngine(TaintEngine):
    """Taint state does not depend on Redis survival; it is removed only for
    sessions idle beyond cfg.taint_state_retention_seconds (prune()).

    Coarse mode keeps session marks; value mode keeps fingerprints of every
    source output so a later sink is denied only when it carries that data.
    A new conversation needs a fresh trusted IdP session claim. The supported
    deployment has one process, which serializes each session's decisions
    before forwarding (one lock per session: taint state is per session, so
    different sessions never wait on each other's decisions).
    All SQLite work runs on the state's dedicated thread, in call order.
    """
    def __init__(self, cfg, state, redis_client=None, *, prune_interval=PRUNE_INTERVAL_SECONDS):
        if cfg.taint_mode not in ("coarse", "value"):
            raise ValueError("Durable production policy requires coarse or value taint mode")
        super().__init__(cfg, redis_client)
        self.state = state
        # Held by whoever is deciding; dropped automatically when no caller references it.
        self._decision_locks = weakref.WeakValueDictionary()
        self.prune_interval = prune_interval
        self._last_prune = time.monotonic()
        self._prune_task = None

    def get_lock(self, session_id):
        lock = self._decision_locks.get(session_id)
        if lock is None:
            lock = self._decision_locks[session_id] = asyncio.Lock()
        return lock

    async def get_level(self, session_id):
        self._maybe_prune()
        tainted = await self.state.run(self.state.contains, session_id)
        return TaintLevel.TAINTED if tainted else TaintLevel.CLEAN

    async def mark_tainted(self, session_id):
        await self.state.run(self.state.mark, session_id)

    async def untaint(self, session_id):
        raise RuntimeError("Production taint cannot be cleared through the runtime API")

    async def capture_source_output(self, session_id, result, request_arguments=None, source_tool=None):
        # Fingerprinting is CPU work on a worker thread; the write keeps call
        # order on the state thread and completes before the reply is released.
        fps = await asyncio.to_thread(self._source_fingerprints, result, request_arguments)
        if fps:
            limit = getattr(self.cfg, "taint_max_session_fingerprints", MAX_SCOPE_VALUES)
            await self.state.run(self.state.add_values, session_id, fps, limit, source_tool)
        return len(fps)

    async def _stored_values(self, session_id):
        return await self.state.run(self.state.values, session_id)

    async def _value_sources(self, session_id, fps):
        return await self.state.run(self.state.value_sources, session_id, fps)

    async def _lookup(self, session_id, fps):
        return await self.state.run(self.state.lookup, session_id, fps)

    async def prune(self):
        """Remove taint of sessions idle beyond the configured retention."""
        retention = getattr(self.cfg, "taint_state_retention_seconds", DEFAULT_RETENTION_SECONDS)
        removed = await self.state.aprune(retention)
        if removed["scopes"]:
            logger.info("pruned taint of %d idle sessions (%d values)", removed["scopes"], removed["values"])
        return removed

    def _maybe_prune(self):
        """Start a background prune at most once per prune_interval."""
        if not self.prune_interval or time.monotonic() - self._last_prune < self.prune_interval:
            return
        if self._prune_task is not None and not self._prune_task.done():
            return
        self._last_prune = time.monotonic()

        async def run():
            try:
                await self.prune()
            except Exception:
                logger.exception("taint retention prune failed")
        self._prune_task = asyncio.get_running_loop().create_task(run())

    async def close(self):
        task, self._prune_task = self._prune_task, None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except BaseException:
                pass
        await super().close()


class SingleWorkerLock:
    """Lifetime process lock on the data directory; acquired during startup."""
    def __init__(self, directory):
        self.path = Path(directory) / "gateway.lock"
        self.file = None

    def acquire(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = self.path.open("a+b")
        try:
            if __import__("os").name == "nt":
                import msvcrt
                self.file.seek(0)
                if self.file.read(1) == b"":
                    self.file.write(b"0"); self.file.flush()
                self.file.seek(0)
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            self.file.close(); self.file = None
            raise RuntimeError("Data directory already owned by another gateway worker")

    def close(self):
        if self.file:
            self.file.close(); self.file = None
