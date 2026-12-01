"""Small durable JSON map; each operation opens and closes its connection."""
import json
import sqlite3
from contextlib import contextmanager
from collections.abc import MutableMapping


class ClosingConnection(sqlite3.Connection):
    """Unlike the standard sqlite context manager, also release the handle."""
    def __exit__(self, *args):
        try:
            return super().__exit__(*args)
        finally:
            self.close()


class DurableMap(MutableMapping):
    def __init__(self, path, namespace):
        self.path, self.namespace = str(path), namespace
        with self.connection() as db:
            db.execute("CREATE TABLE IF NOT EXISTS security_values (namespace TEXT, key TEXT, value TEXT NOT NULL, PRIMARY KEY(namespace,key))")

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=5)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            with db:
                yield db
        finally:
            db.close()

    def __getitem__(self, key):
        with self.connection() as db:
            row = db.execute("SELECT value FROM security_values WHERE namespace=? AND key=?", (self.namespace, key)).fetchone()
        if row is None:
            raise KeyError(key)
        return json.loads(row[0])

    def __setitem__(self, key, value):
        with self.connection() as db:
            db.execute("INSERT OR REPLACE INTO security_values VALUES (?,?,?)", (self.namespace, key, json.dumps(value)))

    def __delitem__(self, key):
        with self.connection() as db:
            if not db.execute("DELETE FROM security_values WHERE namespace=? AND key=?", (self.namespace, key)).rowcount:
                raise KeyError(key)

    def __iter__(self):
        with self.connection() as db:
            return iter([r[0] for r in db.execute("SELECT key FROM security_values WHERE namespace=?", (self.namespace,))])

    def __len__(self):
        with self.connection() as db:
            return db.execute("SELECT COUNT(*) FROM security_values WHERE namespace=?", (self.namespace,)).fetchone()[0]

    def accept_version(self, key, identity):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT value FROM security_values WHERE namespace=? AND key=?", (self.namespace,key)).fetchone()
            prior = json.loads(row[0]) if row else None
            if prior and identity[0] < prior[0]:
                raise ValueError("manifest rollback refused")
            if prior and identity[0] == prior[0] and list(identity) != prior:
                raise ValueError("manifest version equivocation refused")
            db.execute("INSERT OR REPLACE INTO security_values VALUES (?,?,?)", (self.namespace,key,json.dumps(identity)))
