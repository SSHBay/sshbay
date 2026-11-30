"""Bounded operation detail and permanent compact replay receipts."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import sqlite3

from contract import Rejected, require

UNRESOLVED = ("accepted", "running", "unknown")
DETAIL_RETENTION = timedelta(days=90)


class Journal:
    def __init__(self, path, capacity: int = 2048):
        self.path = str(path)
        self.capacity = capacity
        with self.connection() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS operations (
                    id TEXT PRIMARY KEY, manifest_hash TEXT NOT NULL, revision TEXT NOT NULL,
                    expires_at TEXT NOT NULL, status TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS events (
                    sequence INTEGER PRIMARY KEY, operation_id TEXT NOT NULL,
                    status TEXT NOT NULL, occurred_at TEXT NOT NULL, detail TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_by_operation ON events(operation_id, sequence);
                CREATE TABLE IF NOT EXISTS retired_operations (
                    id TEXT PRIMARY KEY, manifest_hash TEXT NOT NULL, revision_digest TEXT NOT NULL,
                    expires_at TEXT NOT NULL, status TEXT NOT NULL, verified INTEGER NOT NULL);
            """)

    @contextmanager
    def connection(self):
        connection = sqlite3.connect(self.path, timeout=2, isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=DELETE")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA secure_delete=ON")
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self):
        with self.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
                connection.execute("COMMIT")
            except BaseException:
                connection.execute("ROLLBACK")
                raise

    @staticmethod
    def row(connection, operation_id):
        item = connection.execute("SELECT * FROM operations WHERE id=?", (operation_id,)).fetchone()
        if item is None:
            item = connection.execute("SELECT * FROM retired_operations WHERE id=?", (operation_id,)).fetchone()
        return dict(item) if item else None

    @staticmethod
    def event(connection, operation_id, status, detail):
        connection.execute("INSERT INTO events(operation_id,status,occurred_at,detail) VALUES(?,?,?,?)",
                           (operation_id, status, datetime.now(timezone.utc).isoformat(), detail))

    def get(self, operation_id):
        with self.connection() as connection:
            return self.row(connection, operation_id)

    def unresolved(self):
        with self.connection() as connection:
            return [dict(item) for item in connection.execute(
                "SELECT * FROM operations WHERE status IN ('accepted','running','unknown')")]

    def accept(self, request):
        # Admission is a write path; status/reconciliation remains strictly read-only.
        # Commit cleanup independently so a rejected new request cannot undo expiry.
        self.prune()
        with self.transaction() as connection:
            existing = self.row(connection, request["operationId"])
            if existing:
                revision_matches = (existing["revision"] == request["revision"] if "revision" in existing else
                                    existing["revision_digest"] == self.revision_digest(request["revision"]))
                require(existing["manifest_hash"] == request["manifestHash"] and
                        revision_matches and
                        existing["expires_at"] == request["expiresAt"], "operationConflict")
                return existing, False
            require(connection.execute("SELECT count(*) FROM operations").fetchone()[0] < self.capacity,
                    "journalCapacity")
            require(connection.execute("SELECT count(*) FROM operations WHERE status IN "
                                       "('accepted','running','unknown')").fetchone()[0] == 0, "hostBusy")
            connection.execute("INSERT INTO operations(id,manifest_hash,revision,expires_at,status) "
                               "VALUES(?,?,?,?, 'accepted')", (request["operationId"], request["manifestHash"],
                                                              request["revision"], request["expiresAt"]))
            self.event(connection, request["operationId"], "accepted", "Durable intent recorded before job registration.")
            return self.row(connection, request["operationId"]), True

    @staticmethod
    def revision_digest(revision):
        return hashlib.sha256(revision.encode("utf-8")).hexdigest()

    def prune(self, now=None):
        """Expire only definitive detail; receipt identity and final outcome never expire."""
        now = now or datetime.now(timezone.utc)
        require(isinstance(now, datetime) and now.tzinfo is not None, "invalidRetentionTime")
        cutoff = now - DETAIL_RETENTION
        retired = 0
        with self.transaction() as connection:
            # Bound each pass by the detail admission limit. The last event must
            # corroborate the terminal row; incomplete/corrupt evidence is never erased.
            rows = connection.execute("SELECT * FROM operations WHERE status IN ('completed','failed') LIMIT ?",
                                      (self.capacity,)).fetchall()
            for item in rows:
                event = connection.execute("SELECT status, occurred_at FROM events WHERE operation_id=? "
                                           "ORDER BY sequence DESC LIMIT 1", (item["id"],)).fetchone()
                require(event is not None and event["status"] == item["status"] and
                        item["verified"] == int(item["status"] == "completed"), "journalCorrupt")
                try:
                    finished = datetime.fromisoformat(event["occurred_at"])
                    require(finished.tzinfo is not None, "journalCorrupt")
                except (ValueError, TypeError) as error:
                    raise Rejected("journalCorrupt") from error
                if finished > cutoff:
                    continue
                connection.execute("INSERT INTO retired_operations VALUES(?,?,?,?,?,?)",
                                   (item["id"], item["manifest_hash"], self.revision_digest(item["revision"]),
                                    item["expires_at"], item["status"], item["verified"]))
                connection.execute("DELETE FROM events WHERE operation_id=?", (item["id"],))
                connection.execute("DELETE FROM operations WHERE id=?", (item["id"],))
                retired += 1
        # secure_delete removes payload bytes from reusable pages. Avoid VACUUM:
        # it rewrites the whole journal and can delay accepted workers or exhaust disk.
        return retired

    def claim(self, operation_id):
        with self.transaction() as connection:
            item = self.row(connection, operation_id)
            require(item is not None, "unknownOperation")
            if item["status"] != "accepted":
                return None
            connection.execute("UPDATE operations SET status='running' WHERE id=?", (operation_id,))
            self.event(connection, operation_id, "running", "The worker claimed this operation once.")
            return self.row(connection, operation_id)

    def finish(self, operation_id, status, detail):
        require(status in ("completed", "failed", "unknown"), "invalidTransition")
        with self.transaction() as connection:
            item = self.row(connection, operation_id)
            require(item is not None and item["status"] == "running", "invalidTransition")
            connection.execute("UPDATE operations SET status=?,verified=? WHERE id=?",
                               (status, int(status == "completed"), operation_id))
            self.event(connection, operation_id, status, detail)
            return self.row(connection, operation_id)

    def retire_dead_unresolved(self, operation_id, detail):
        with self.transaction() as connection:
            item = self.row(connection, operation_id)
            require(item is not None and item["status"] in UNRESOLVED, "invalidTransition")
            connection.execute("UPDATE operations SET status='failed',verified=0 WHERE id=?", (operation_id,))
            self.event(connection, operation_id, "failed", detail)
            return self.row(connection, operation_id)
