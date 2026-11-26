"""Single-worker, durable security state for the supported production profile."""
import asyncio
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from interceptor.taint import TaintEngine, TaintLevel, _SATURATED

# Durable per-session bound on stored source fingerprints. Past it the session
# is saturated: every later sink call that carries any data is denied.
MAX_SCOPE_VALUES = 200_000


class DurableState:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS tainted (scope TEXT PRIMARY KEY)")
            db.execute("CREATE TABLE IF NOT EXISTS quarantine (tool TEXT PRIMARY KEY)")
        self._migrate_taint_values()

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

    def add_values(self, scope, fingerprints, limit=MAX_SCOPE_VALUES, source=None):
        """Persist fingerprints with their source tool atomically; saturate instead
        of dropping any. source=None records unknown provenance."""
        fingerprints = set(fingerprints)
        source = source or None
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            count = db.execute("SELECT COUNT(*) FROM taint_values WHERE scope=?", (scope,)).fetchone()[0]
            if count + len(fingerprints) > limit:
                fingerprints = {_SATURATED}
            db.executemany("INSERT OR IGNORE INTO taint_values (scope, fp, source) VALUES (?, ?, ?)",
                           [(scope, fp, source) for fp in fingerprints])

    def values(self, scope):
        with self.connect() as db:
            return {row[0] for row in db.execute("SELECT DISTINCT fp FROM taint_values WHERE scope=?", (scope,))}

    def value_sources(self, scope, fingerprints):
        """{fp: set of recorded source tools}; None marks unknown provenance."""
        fingerprints = sorted(set(fingerprints))
        out = {fp: set() for fp in fingerprints}
        with self.connect() as db:
            for start in range(0, len(fingerprints), 500):
                chunk = fingerprints[start:start + 500]
                rows = db.execute("SELECT fp, source FROM taint_values WHERE scope=? AND fp IN (%s)"
                                  % ",".join("?" * len(chunk)), (scope, *chunk))
                for fp, source in rows:
                    out[fp].add(source)
        return {fp: (found or {None}) for fp, found in out.items()}

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        try:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                yield db
        finally:
            db.close()

    def contains(self, scope):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM tainted WHERE scope=?", (scope,)).fetchone() is not None

    def mark(self, scope):
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO tainted VALUES (?)", (scope,))

    def quarantine(self, tool):
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO quarantine VALUES (?)", (tool,))

    def quarantined(self):
        with self.connect() as db:
            return {row[0] for row in db.execute("SELECT tool FROM quarantine")}


class DurableTaintEngine(TaintEngine):
    """Taint state never expires automatically or depends on Redis survival.

    Coarse mode keeps session marks; value mode keeps fingerprints of every
    source output so a later sink is denied only when it carries that data.
    A new conversation needs a fresh trusted IdP session claim. The supported
    deployment has one process, which serializes decisions before forwarding.
    """
    def __init__(self, cfg, state, redis_client=None):
        if cfg.taint_mode not in ("coarse", "value"):
            raise ValueError("Durable production policy requires coarse or value taint mode")
        super().__init__(cfg, redis_client)
        self.state = state
        self._decision_lock = asyncio.Lock()

    def get_lock(self, session_id):
        return self._decision_lock

    async def get_level(self, session_id):
        return TaintLevel.TAINTED if self.state.contains(session_id) else TaintLevel.CLEAN

    async def mark_tainted(self, session_id):
        self.state.mark(session_id)

    async def untaint(self, session_id):
        raise RuntimeError("Production taint cannot be cleared through the runtime API")

    async def capture_source_output(self, session_id, result, request_arguments=None, source_tool=None):
        fps = self._source_fingerprints(result, request_arguments)
        if fps:
            self.state.add_values(session_id, fps, source=source_tool)
        return len(fps)

    async def _stored_values(self, session_id):
        return self.state.values(session_id)

    async def _value_sources(self, session_id, fps):
        return self.state.value_sources(session_id, fps)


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
