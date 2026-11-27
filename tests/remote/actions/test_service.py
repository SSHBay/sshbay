from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))
from contract import Rejected, SERVICE, decode_request
from journal import Journal
from service import ActionService


class FakeHost:
    machine, boot, policy_hash = "a" * 32, "22222222-2222-4222-8222-222222222222", "b" * 64

    def __init__(self):
        self.baseline = {"unitSha256": "c" * 64, "invocationId": "d" * 32, "mainPid": "123"}
        self.launched, self.effects = [], []
        self.active, self.error = True, None

    def exclusive(self, wait_seconds=0):
        return nullcontext()

    def inspect(self, kind, targets):
        return dict(self.baseline)

    def launch(self, operation):
        self.launched.append(operation)

    def job_active(self, operation):
        return self.active

    def perform(self, manifest):
        self.effects.append(manifest)
        if self.error:
            raise self.error
        self.baseline["invocationId"] = "e" * 32


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Journal(Path(self.temp.name) / "journal.sqlite3")
        self.host = FakeHost()
        self.now = datetime(2026, 11, 11, 12, tzinfo=timezone.utc)
        self.service = ActionService(self.host, self.store, lambda: self.now)
        self.inspect = {"protocol": 1, "verb": "inspect", "machineId": self.host.machine,
                        "kind": "serviceRestart", "targets": [SERVICE]}
        evidence = self.service.handle(self.inspect)["evidence"]
        self.accept = {"protocol": 1, "verb": "accept", "machineId": self.host.machine,
                       "operationId": "11111111-1111-4111-8111-111111111111",
                       "manifestHash": "f" * 64, "revision": evidence["revision"],
                       "expiresAt": (self.now + timedelta(minutes=4)).isoformat()}
        self.status = {key: value for key, value in self.accept.items()
                       if key not in ("revision", "expiresAt")}
        self.status["verb"] = "status"

    def tearDown(self):
        self.temp.cleanup()

    def test_repeated_inspection_is_stable_and_acceptance_is_not_the_effect(self):
        self.assertEqual(self.accept["revision"], self.service.handle(self.inspect)["evidence"]["revision"])
        result = self.service.handle(decode_request(json.dumps(self.accept).encode()))
        self.assertEqual("accepted", result["status"])
        self.assertFalse(result["verified"])
        self.assertEqual([], self.host.effects)
        self.service.handle(self.accept)
        self.assertEqual([self.accept["operationId"]], self.host.launched)

    def test_worker_claims_once_and_completion_survives_reopen(self):
        self.service.handle(self.accept)
        self.service.worker(self.accept["operationId"])
        self.service.worker(self.accept["operationId"])
        self.assertEqual(1, len(self.host.effects))
        reopened = ActionService(self.host, Journal(self.store.path), lambda: self.now)
        result = reopened.handle(self.status)
        self.assertEqual("completed", result["status"])
        self.assertTrue(result["verified"])

    def test_retired_receipt_reconciles_without_relaunch_or_new_verification(self):
        self.service.handle(self.accept)
        self.service.worker(self.accept["operationId"])
        with self.store.transaction() as connection:
            connection.execute("UPDATE events SET occurred_at='2000-01-01T12:00:00+00:00'")
        self.assertEqual(1, self.store.prune())
        reopened = ActionService(self.host, Journal(self.store.path), lambda: self.now)
        before = Path(self.store.path).read_bytes()
        result = reopened.handle(self.status)
        self.assertEqual("completed", result["status"])
        self.assertTrue(result["verified"])
        self.assertEqual(before, Path(self.store.path).read_bytes(), "Reading a receipt mutated the journal")
        self.assertEqual(result, reopened.handle(self.accept))
        reopened.worker(self.accept["operationId"])
        self.assertEqual(1, len(self.host.launched))
        self.assertEqual(1, len(self.host.effects))
        with self.assertRaisesRegex(Rejected, "operationConflict"):
            reopened.handle(self.accept | {"expiresAt": (self.now + timedelta(minutes=5)).isoformat()})
        with self.assertRaisesRegex(Rejected, "recoveryNotPermitted"):
            reopened.recover_unclaimed(self.accept["operationId"])

    def test_machine_policy_boot_and_baseline_drift_reject_before_acceptance(self):
        for attribute, changed in (("machine", "9" * 32), ("boot", "33333333-3333-4333-8333-333333333333"),
                                   ("policy_hash", "9" * 64)):
            old = getattr(self.host, attribute)
            setattr(self.host, attribute, changed)
            with self.subTest(attribute=attribute), self.assertRaises(Rejected):
                self.service.handle(self.accept)
            setattr(self.host, attribute, old)
        self.host.baseline["mainPid"] = "456"
        with self.assertRaisesRegex(Rejected, "evidenceChanged"):
            self.service.handle(self.accept)
        self.assertIsNone(self.store.get(self.accept["operationId"]))

    def test_expired_or_excessive_approval_never_dispatches(self):
        for seconds in (-1, 0, 301):
            with self.subTest(seconds=seconds), self.assertRaisesRegex(Rejected, "approvalExpired"):
                self.service.handle(self.accept | {"expiresAt": (self.now + timedelta(seconds=seconds)).isoformat()})
        self.assertEqual([], self.host.launched)

    def test_worker_revalidates_and_changed_state_fails_without_effect(self):
        self.service.handle(self.accept)
        self.host.baseline["mainPid"] = "456"
        self.assertFalse(self.service.worker(self.accept["operationId"]))
        self.assertEqual([], self.host.effects)
        self.assertEqual("failed", self.service.handle(self.status)["status"])

    def test_lost_worker_status_is_unknown_and_read_only(self):
        self.service.handle(self.accept)
        self.store.claim(self.accept["operationId"])
        self.host.active = False
        before = Path(self.store.path).read_bytes()
        self.assertEqual("unknown", self.service.handle(self.status)["status"])
        self.assertEqual(before, Path(self.store.path).read_bytes())
        with self.assertRaisesRegex(Rejected, "recoveryNotPermitted"):
            self.service.recover_unclaimed(self.accept["operationId"])
        self.assertEqual(1, len(self.host.launched))

    def test_registration_gap_requires_explicit_recovery_and_still_claims_once(self):
        self.store.accept(self.accept)
        self.host.active = False
        self.assertEqual("unknown", self.service.handle(self.status)["status"])
        self.assertEqual([], self.host.launched)
        self.service.recover_unclaimed(self.accept["operationId"])
        self.service.worker(self.accept["operationId"])
        self.assertEqual(1, len(self.host.effects))

    def test_partial_effect_is_unknown_and_never_reexecuted(self):
        self.service.handle(self.accept)
        self.host.error = TimeoutError("No completion acknowledgement")
        self.assertFalse(self.service.worker(self.accept["operationId"]))
        self.service.worker(self.accept["operationId"])
        self.assertEqual("unknown", self.service.handle(self.status)["status"])
        self.assertEqual(1, len(self.host.effects))

    def test_accepted_worker_waits_for_concurrent_preview_then_claims_once(self):
        self.service.handle(self.accept)
        lock, waiting, finished = threading.Lock(), threading.Event(), threading.Event()
        failures = []

        @contextmanager
        def exclusive(wait_seconds=0):
            waiting.set()
            if not lock.acquire(timeout=wait_seconds):
                raise Rejected("hostBusy")
            try:
                yield
            finally:
                lock.release()

        def worker():
            try:
                self.service.worker(self.accept["operationId"])
            except Exception as error:
                failures.append(error)
            finally:
                finished.set()

        self.host.exclusive = exclusive
        lock.acquire()
        thread = threading.Thread(target=worker)
        thread.start()
        try:
            self.assertTrue(waiting.wait(1))
            self.assertFalse(finished.wait(0.05), "Worker abandoned accepted work during a short preview")
            self.assertEqual("accepted", self.store.get(self.accept["operationId"])["status"])
        finally:
            lock.release()
            thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertEqual([], failures)
        self.assertEqual("completed", self.service.handle(self.status)["status"])
        self.service.worker(self.accept["operationId"])
        self.assertEqual(1, len(self.host.effects))


if __name__ == "__main__":
    unittest.main()
