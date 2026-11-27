from pathlib import Path
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))
from contract import Rejected
from journal import Journal


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "journal.sqlite3"
        self.store = Journal(self.path)
        self.request = {"operationId": "11111111-1111-4111-8111-111111111111",
                        "manifestHash": "a" * 64, "revision": "opaque-review",
                        "expiresAt": "2026-11-11T12:00:00+00:00"}

    def tearDown(self):
        self.temp.cleanup()

    def test_acceptance_is_durable_and_duplicate_is_not_new_work(self):
        row, created = self.store.accept(self.request)
        self.assertTrue(created)
        self.assertEqual("accepted", row["status"])
        row, created = Journal(self.path).accept(self.request)
        self.assertFalse(created)
        self.assertEqual("accepted", row["status"])

    def test_operation_id_cannot_be_rebound(self):
        self.store.accept(self.request)
        with self.assertRaises(Rejected):
            self.store.accept(self.request | {"manifestHash": "b" * 64})

    def test_claim_is_one_use_and_unknown_blocks_conflicting_work(self):
        self.store.accept(self.request)
        self.assertEqual("running", self.store.claim(self.request["operationId"])["status"])
        self.assertIsNone(self.store.claim(self.request["operationId"]))
        self.store.finish(self.request["operationId"], "unknown", "Worker stopped.")
        self.assertIsNone(Journal(self.path).claim(self.request["operationId"]))
        with self.assertRaisesRegex(Rejected, "hostBusy"):
            self.store.accept(self.request | {"operationId": "22222222-2222-4222-8222-222222222222"})

    def test_completed_identity_is_retained_and_capacity_does_not_evict_it(self):
        self.store.accept(self.request)
        self.store.claim(self.request["operationId"])
        self.store.finish(self.request["operationId"], "completed", "Verified.")
        item, created = Journal(self.path).accept(self.request)
        self.assertFalse(created)
        self.assertEqual(1, item["verified"])
        with self.assertRaisesRegex(Rejected, "journalCapacity"):
            Journal(self.path, capacity=1).accept(self.request | {
                "operationId": "22222222-2222-4222-8222-222222222222"})


if __name__ == "__main__":
    unittest.main()
