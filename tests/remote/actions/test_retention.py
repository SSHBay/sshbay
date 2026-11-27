from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
import hashlib
from concurrent.futures import ThreadPoolExecutor

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))
from contract import Rejected
from journal import Journal


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "journal.sqlite3"
        self.store = Journal(self.path, capacity=1)
        self.request = {"operationId": "11111111-1111-4111-8111-111111111111",
                        "manifestHash": "a" * 64, "revision": "private-reviewed-payload",
                        "expiresAt": "2000-01-01T12:00:00+00:00"}
        self.next_request = self.request | {"operationId": "22222222-2222-4222-8222-222222222222"}

    def tearDown(self):
        self.temp.cleanup()

    def complete(self, status="completed"):
        self.store.accept(self.request)
        self.store.claim(self.request["operationId"])
        self.store.finish(self.request["operationId"], status, "old private detail")
        with self.store.transaction() as connection:
            connection.execute("UPDATE events SET occurred_at=?", ("2000-01-01T12:00:00+00:00",))

    def test_old_definitive_result_frees_detail_capacity_without_losing_its_receipt(self):
        self.complete()
        try:
            row, created = self.store.accept(self.next_request)
        except Rejected as error:
            self.fail("An expired definitive result still consumes a detail slot: " + error.code)
        self.assertTrue(created)
        self.assertEqual("accepted", row["status"])
        receipt, created = Journal(self.path, capacity=1).accept(self.request)
        self.assertFalse(created)
        self.assertEqual("completed", receipt["status"])
        self.assertEqual(1, receipt["verified"])
        self.assertNotIn("revision", receipt)
        self.assertIsNone(self.store.claim(self.request["operationId"]))
        with self.store.connection() as connection:
            self.assertEqual(0, connection.execute("SELECT count(*) FROM events WHERE operation_id=?",
                                                 (self.request["operationId"],)).fetchone()[0])

    def test_exact_ninety_day_boundary_uses_terminal_time(self):
        self.complete()
        completed_at = datetime(2026, 11, 11, 12, tzinfo=timezone.utc)
        with self.store.transaction() as connection:
            connection.execute("UPDATE events SET occurred_at=? WHERE status='completed'", (completed_at.isoformat(),))
        boundary = completed_at + timedelta(days=90)
        self.assertEqual(0, self.store.prune(boundary - timedelta(microseconds=1)))
        self.assertIn("revision", self.store.get(self.request["operationId"]))
        self.assertEqual(1, self.store.prune(boundary))
        self.assertEqual(0, self.store.prune(boundary))

    def test_accepted_running_and_unknown_remain_detailed_without_age_limit(self):
        for status in ("accepted", "running", "unknown"):
            with self.subTest(status=status):
                path = Path(self.temp.name) / (status + ".sqlite3")
                store = Journal(path, capacity=1)
                store.accept(self.request)
                if status != "accepted":
                    store.claim(self.request["operationId"])
                if status == "unknown":
                    store.finish(self.request["operationId"], "unknown", "Uncertain external effect.")
                with store.transaction() as connection:
                    connection.execute("UPDATE events SET occurred_at='2000-01-01T12:00:00+00:00'")
                self.assertEqual(0, store.prune(datetime(2099, 1, 1, tzinfo=timezone.utc)))
                self.assertEqual(self.request["revision"], store.get(self.request["operationId"])["revision"])
                self.assertEqual(status, store.unresolved()[0]["status"])
                with self.assertRaisesRegex(Rejected, "journalCapacity"):
                    store.accept(self.next_request)

    def test_retired_identity_cannot_be_rebound_or_reclaimed(self):
        self.complete()
        self.assertEqual(1, self.store.prune())
        reopened = Journal(self.path)
        for field, value in (("manifestHash", "b" * 64), ("revision", "different-review"),
                             ("expiresAt", "2099-01-01T12:00:00+00:00")):
            with self.subTest(field=field), self.assertRaisesRegex(Rejected, "operationConflict"):
                reopened.accept(self.request | {field: value})
        receipt = reopened.get(self.request["operationId"])
        self.assertEqual(hashlib.sha256(self.request["revision"].encode()).hexdigest(), receipt["revision_digest"])
        self.assertIsNone(reopened.claim(self.request["operationId"]))
        with self.assertRaisesRegex(Rejected, "invalidTransition"):
            reopened.finish(self.request["operationId"], "completed", "Forged completion.")

    def test_failed_receipt_remains_failed_and_never_becomes_verified(self):
        self.complete("failed")
        self.assertEqual(1, self.store.prune())
        receipt, created = self.store.accept(self.request)
        self.assertFalse(created)
        self.assertEqual("failed", receipt["status"])
        self.assertEqual(0, receipt["verified"])

    def test_failed_cleanup_rolls_back_tombstone_and_payload_deletion_together(self):
        self.complete()
        with self.store.connection() as connection:
            connection.execute("CREATE TRIGGER reject_cleanup BEFORE DELETE ON events "
                               "BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.prune()
        with self.store.connection() as connection:
            self.assertEqual(0, connection.execute("SELECT count(*) FROM retired_operations").fetchone()[0])
            self.assertEqual(3, connection.execute("SELECT count(*) FROM events").fetchone()[0])
            connection.execute("DROP TRIGGER reject_cleanup")
        self.assertEqual(self.request["revision"], Journal(self.path).get(self.request["operationId"])["revision"])
        self.assertEqual(1, self.store.prune())

    def test_cleanup_erases_payload_and_makes_database_pages_reusable(self):
        self.request["revision"] = "private-reviewed-payload" * 400
        self.complete()
        before = self.path.stat().st_size
        self.assertIn(b"private-reviewed-payload", self.path.read_bytes())
        self.store.prune()
        self.assertNotIn(b"private-reviewed-payload", self.path.read_bytes())
        self.assertNotIn(b"old private detail", self.path.read_bytes())
        with self.store.connection() as connection:
            reusable = connection.execute("PRAGMA freelist_count").fetchone()[0]
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        self.assertTrue(reusable > 0 or self.path.stat().st_size < before)

    def test_malformed_terminal_evidence_fails_closed(self):
        self.complete()
        with self.store.transaction() as connection:
            connection.execute("UPDATE events SET occurred_at='not-a-date' WHERE status='completed'")
        with self.assertRaisesRegex(Rejected, "journalCorrupt"):
            self.store.prune()
        self.assertIn("revision", self.store.get(self.request["operationId"]))

    def test_concurrent_cleanup_and_duplicate_admission_preserve_one_identity(self):
        self.complete()
        with ThreadPoolExecutor(max_workers=2) as pool:
            pruning = pool.submit(self.store.prune)
            admission = pool.submit(Journal(self.path).accept, self.request)
            self.assertIn(pruning.result(), (0, 1))
            receipt, created = admission.result()
        self.assertFalse(created)
        self.assertEqual("completed", receipt["status"])
        with self.store.connection() as connection:
            self.assertEqual(0, connection.execute("SELECT count(*) FROM operations").fetchone()[0])
            self.assertEqual(1, connection.execute("SELECT count(*) FROM retired_operations").fetchone()[0])

    def test_legacy_database_reopens_without_changing_existing_evidence(self):
        self.complete()
        with self.store.connection() as connection:
            baseline = [tuple(row) for row in connection.execute("SELECT * FROM events ORDER BY sequence")]
            connection.execute("DROP TABLE retired_operations")
        reopened = Journal(self.path)
        with reopened.connection() as connection:
            self.assertEqual(baseline, [tuple(row) for row in connection.execute("SELECT * FROM events ORDER BY sequence")])
        self.assertEqual(1, reopened.prune())


if __name__ == "__main__":
    unittest.main()
