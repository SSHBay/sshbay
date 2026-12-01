from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))

from contract import DefiniteFailure, EffectNotStarted, Rejected, decode_request
from journal import Journal
from production_policy import (
    FORBIDDEN_SERVICES, valid_local_probe_url, valid_production_targets,
    valid_unit_name, validate_production_policy, validate_production_transaction,
)
from service import ActionService


def sample_policy(machine="a" * 32, **overrides):
    policy = {
        "protocol": 1,
        "mode": "production",
        "machineId": machine,
        "allowedServices": ["pm2-gunbot.service", "fail2ban.service", "postfix@-.service", "docker.service"],
        "apt": {
            "allowRefresh": True,
            "allowPackageUpdate": True,
            "maxPackagesPerOperation": 20,
            "allowRemovals": False,
            "allowDowngrades": False,
            "allowHeld": False,
        },
    }
    policy.update(overrides)
    return policy


class FakeProductionHost:
    production = True

    def __init__(self, policy=None):
        self.machine = "a" * 32
        self.boot = str(uuid.uuid4())
        self.policy = validate_production_policy(policy or sample_policy(self.machine), self.machine)
        self.policy_hash = "b" * 64
        self.launched = []
        self.performed = []
        self.active_jobs = set()
        self.invocation = "1" * 32
        self.fail_perform = None

    def capabilities(self):
        apt = self.policy["apt"]
        return {
            "allowedServices": list(self.policy["allowedServices"]),
            "aptRefresh": apt["allowRefresh"],
            "packageUpdate": apt["allowPackageUpdate"],
            "maxPackagesPerOperation": apt["maxPackagesPerOperation"],
            "policyHash": self.policy_hash,
            "capabilityVersion": 2,
            "features": ["serviceRestart", "aptRefresh", "packageUpdate", "localProbe"],
            "allowedLocalProbes": list(self.policy.get("localProbes", [])),
        }

    def local_probe(self, url):
        if url not in self.policy.get("localProbes", []):
            raise Rejected("invalidRequest")
        return {"url": url, "ok": True, "statusCode": 200, "latencyMs": 3, "detail": "HTTP 200 OK"}

    @contextmanager
    def exclusive(self, wait_seconds=0):
        yield

    def inspect(self, kind, targets):
        if kind == "serviceRestart":
            if len(targets) != 1 or targets[0] not in self.policy["allowedServices"]:
                raise Rejected("unitPolicyChanged")
            return {"unit": targets[0], "unitSha256": "c" * 64, "dropInSha256": {},
                    "invocationId": self.invocation, "mainPid": "1234"}
        if kind == "aptRefresh":
            return {"aptSourcesSha256": "d" * 64, "dpkgStatusSha256": "e" * 64, "holds": ["docker-ce"]}
        if kind == "packageUpdate":
            rows = [{"name": t, "installedVersion": "1.0-1", "candidateVersion": "1.0-2",
                     "held": False, "effect": "upgrade"} for t in targets]
            validated = validate_production_transaction(rows, targets, self.policy["apt"])
            return {"aptSourcesSha256": "d" * 64, "dpkgStatusSha256": "e" * 64,
                    "holds": ["docker-ce"], "packages": validated}
        raise Rejected("invalidRequest")

    def perform(self, manifest):
        if self.fail_perform:
            raise self.fail_perform
        self.performed.append(manifest)
        if manifest["kind"] == "serviceRestart":
            self.invocation = "2" * 32

    def launch(self, operation_id, kind="serviceRestart"):
        self.launched.append((operation_id, kind))
        self.active_jobs.add(operation_id)

    def job_active(self, operation_id):
        return operation_id in self.active_jobs


class ProductionActionTests(unittest.TestCase):
    def test_policy_validation_rejects_lockout_services_and_unsafe_apt_flags(self):
        self.assertEqual("production", validate_production_policy(sample_policy(), "a" * 32)["mode"])
        for forbidden in sorted(FORBIDDEN_SERVICES):
            with self.subTest(forbidden=forbidden), self.assertRaises(Rejected):
                validate_production_policy(sample_policy(allowedServices=[forbidden]), "a" * 32)
        for bad_apt in (
            {"allowRemovals": True}, {"allowDowngrades": True}, {"allowHeld": True},
            {"maxPackagesPerOperation": 0}, {"maxPackagesPerOperation": 21},
        ):
            apt = dict(sample_policy()["apt"], **bad_apt)
            with self.subTest(bad_apt=bad_apt), self.assertRaises(Rejected):
                validate_production_policy(sample_policy(apt=apt), "a" * 32)
        with self.assertRaises(Rejected):
            validate_production_policy(sample_policy(allowedServices=["cron.service", "cron.service"]), "a" * 32)
        with self.assertRaises(Rejected):
            validate_production_policy(sample_policy(machineId="f" * 32), "a" * 32)

    def test_production_request_contract_and_transaction_bounds(self):
        cap = decode_request(json.dumps({"protocol": 1, "verb": "capabilities", "machineId": "a" * 32}).encode(), production=True)
        self.assertEqual("capabilities", cap["verb"])
        with self.assertRaises(Rejected):
            decode_request(json.dumps({"protocol": 1, "verb": "capabilities", "machineId": "a" * 32}).encode(), production=False)
        self.assertTrue(valid_production_targets("serviceRestart", ["postfix@-.service"]))
        self.assertFalse(valid_production_targets("serviceRestart", ["ssh.service"]))
        self.assertFalse(valid_production_targets("serviceRestart", ["a.service", "b.service"]))
        self.assertTrue(valid_production_targets("packageUpdate", ["curl", "libcurl4t64"]))
        self.assertFalse(valid_production_targets("packageUpdate", ["curl", "curl"]))
        self.assertFalse(valid_production_targets("packageUpdate", [f"pkg{i}" for i in range(21)]))

        apt_policy = sample_policy()["apt"]
        rows = [
            {"name": "curl", "installedVersion": "8.5.0-2ubuntu10.1", "candidateVersion": "8.5.0-2ubuntu10.2", "held": False, "effect": "upgrade"},
            {"name": "libcurl4t64", "installedVersion": None, "candidateVersion": "8.5.0-2ubuntu10.2", "held": False, "effect": "add"},
        ]
        self.assertEqual(2, len(validate_production_transaction(rows, ["curl"], apt_policy)))
        for bad_row in (
            {"name": "curl", "installedVersion": "1.0", "candidateVersion": "2.0", "held": True, "effect": "upgrade"},
            {"name": "curl", "installedVersion": "1.0", "candidateVersion": "2.0", "held": False, "effect": "remove"},
            {"name": "curl", "installedVersion": "2.0", "candidateVersion": "1.0", "held": False, "effect": "downgrade"},
            {"name": "curl", "installedVersion": "1.0", "candidateVersion": "1.0", "held": False, "effect": "upgrade"},
        ):
            with self.subTest(bad_row=bad_row), self.assertRaises(Rejected):
                validate_production_transaction([bad_row], ["curl"], apt_policy)

    def test_production_service_lifecycle_restart_refresh_and_package_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc)
            host = FakeProductionHost()
            service = ActionService(host, Journal(Path(tmp) / "journal.sqlite3"), clock=lambda: now)

            caps = service.handle({"protocol": 1, "verb": "capabilities", "machineId": host.machine})
            self.assertTrue(caps["ok"])
            self.assertIn("pm2-gunbot.service", caps["capabilities"]["allowedServices"])

            for kind, targets in (
                ("serviceRestart", ["pm2-gunbot.service"]),
                ("aptRefresh", []),
                ("packageUpdate", ["curl", "openssl"]),
            ):
                inspected = service.handle({"protocol": 1, "verb": "inspect", "machineId": host.machine,
                                            "kind": kind, "targets": targets})
                ev = inspected["evidence"]
                self.assertEqual("ubuntu-production-v1", ev["adapterVersion"])
                self.assertEqual([], ev["blockers"])
                if kind == "serviceRestart":
                    self.assertEqual("pm2-gunbot.service", ev["workload"]["id"])
                op_id = str(uuid.uuid4())
                manifest_hash = "9" * 64
                accepted = service.handle({
                    "protocol": 1, "verb": "accept", "machineId": host.machine,
                    "operationId": op_id, "manifestHash": manifest_hash,
                    "expiresAt": (now + timedelta(minutes=2)).isoformat(),
                    "revision": ev["revision"],
                })
                self.assertEqual("accepted", accepted["status"])
                self.assertEqual((op_id, kind), host.launched[-1])
                self.assertTrue(service.worker(op_id))
                host.active_jobs.discard(op_id)
                final = service.handle({"protocol": 1, "verb": "status", "machineId": host.machine,
                                        "operationId": op_id, "manifestHash": manifest_hash})
                self.assertEqual("completed", final["status"])
                self.assertTrue(final["verified"])

            # Unlisted service is blocked cleanly during inspect.
            blocked = service.handle({"protocol": 1, "verb": "inspect", "machineId": host.machine,
                                      "kind": "serviceRestart", "targets": ["unlisted.service"]})
            self.assertTrue(blocked["evidence"]["blockers"])

            # EffectNotStarted marks failed cleanly without unknown outcome.
            inspected = service.handle({"protocol": 1, "verb": "inspect", "machineId": host.machine,
                                        "kind": "aptRefresh", "targets": []})
            op_fail = str(uuid.uuid4())
            service.handle({"protocol": 1, "verb": "accept", "machineId": host.machine,
                            "operationId": op_fail, "manifestHash": "8" * 64,
                            "expiresAt": (now + timedelta(minutes=2)).isoformat(),
                            "revision": inspected["evidence"]["revision"]})
            host.fail_perform = EffectNotStarted("packageManagerBusy", "locks")
            self.assertFalse(service.worker(op_fail))
            host.active_jobs.discard(op_fail)
            failed = service.handle({"protocol": 1, "verb": "status", "machineId": host.machine,
                                     "operationId": op_fail, "manifestHash": "8" * 64})
            self.assertEqual("failed", failed["status"])
            self.assertFalse(failed["verified"])

    def test_case_insensitive_forbidden_local_probe_and_recovery_kind(self):
        self.assertFalse(valid_unit_name("SSH.SERVICE"))
        self.assertTrue(valid_local_probe_url("http://127.0.0.1:8080/healthz"))
        self.assertFalse(valid_local_probe_url("https://192.168.1.1:8080/health"))
        self.assertFalse(valid_local_probe_url("http://127.0.0.1:8080@evil.com/x"))

        policy = sample_policy("a" * 32, localProbes=["http://127.0.0.1:8080/healthz"])
        validated = validate_production_policy(policy, "a" * 32)
        self.assertEqual(["http://127.0.0.1:8080/healthz"], validated["localProbes"])
        req = decode_request(json.dumps({"protocol": 1, "verb": "localProbe", "machineId": "a" * 32, "url": "http://127.0.0.1:8080/healthz"}).encode(), production=True)
        self.assertEqual("localProbe", req["verb"])

        with tempfile.TemporaryDirectory() as tmp:
            now = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
            host = FakeProductionHost(policy=policy)
            svc = ActionService(host, Journal(Path(tmp) / "journal.sqlite3"), clock=lambda: now)
            res = svc.handle(req)
            self.assertTrue(res["probe"]["ok"])

            # Unclaimed aptRefresh recovery preserves kind="aptRefresh" (not default serviceRestart).
            ev = svc.handle({"protocol": 1, "verb": "inspect", "machineId": host.machine, "kind": "aptRefresh", "targets": []})["evidence"]
            op_id = str(uuid.uuid4())
            with svc.host.exclusive():
                svc.journal.accept({
                    "protocol": 1, "verb": "accept", "machineId": host.machine,
                    "operationId": op_id, "manifestHash": "7" * 64,
                    "expiresAt": (now + timedelta(minutes=2)).isoformat(), "revision": ev["revision"],
                })
            svc.recover_unclaimed(op_id)
            self.assertEqual((op_id, "aptRefresh"), host.launched[-1])

    def test_definite_failure_and_stale_worker_retirement_avoid_permanent_host_busy(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
            host = FakeProductionHost()
            host.clean_dpkg = True
            host.can_retire_stale_unresolved = lambda: host.clean_dpkg
            svc = ActionService(host, Journal(Path(tmp) / "journal.sqlite3"), clock=lambda: now)

            ev = svc.handle({"protocol": 1, "verb": "inspect", "machineId": host.machine,
                             "kind": "serviceRestart", "targets": ["pm2-gunbot.service"]})["evidence"]
            op1 = str(uuid.uuid4())
            svc.handle({"protocol": 1, "verb": "accept", "machineId": host.machine, "operationId": op1,
                        "manifestHash": "1" * 64, "expiresAt": (now + timedelta(minutes=2)).isoformat(),
                        "revision": ev["revision"]})
            host.fail_perform = DefiniteFailure("commandFailed", "execution")
            self.assertFalse(svc.worker(op1))
            host.active_jobs.discard(op1)
            self.assertEqual("failed", svc.handle({"protocol": 1, "verb": "status", "machineId": host.machine,
                                                   "operationId": op1, "manifestHash": "1" * 64})["status"])

            # Next operation succeeds immediately without hostBusy.
            host.fail_perform = None
            op2 = str(uuid.uuid4())
            accepted = svc.handle({"protocol": 1, "verb": "accept", "machineId": host.machine, "operationId": op2,
                                   "manifestHash": "2" * 64, "expiresAt": (now + timedelta(minutes=2)).isoformat(),
                                   "revision": ev["revision"]})
            self.assertEqual("accepted", accepted["status"])

            # Simulate dead worker that left op2 in unknown state: retired when clean, blocked when dirty.
            host.fail_perform = RuntimeError("worker crashed")
            self.assertFalse(svc.worker(op2))
            host.active_jobs.discard(op2)
            host.clean_dpkg = False
            op3 = str(uuid.uuid4())
            with self.assertRaisesRegex(Rejected, "hostBusy"):
                svc.handle({"protocol": 1, "verb": "accept", "machineId": host.machine, "operationId": op3,
                            "manifestHash": "3" * 64, "expiresAt": (now + timedelta(minutes=2)).isoformat(),
                            "revision": ev["revision"]})
            host.clean_dpkg = True
            host.fail_perform = None
            accepted3 = svc.handle({"protocol": 1, "verb": "accept", "machineId": host.machine, "operationId": op3,
                                    "manifestHash": "3" * 64, "expiresAt": (now + timedelta(minutes=2)).isoformat(),
                                    "revision": ev["revision"]})
            self.assertEqual("accepted", accepted3["status"])

    def test_contract_codes_and_production_apt_auto_mark_and_refresh_failure(self):
        from contract import FAILURE_CODES
        from production_apt import ProductionAptBackend
        from unittest import mock

        self.assertIn("unsafePayloadPath", FAILURE_CODES)
        self.assertIn("invalidAptHooks", FAILURE_CODES)

        class _FakePkg:
            def __init__(self, version, auto):
                self.installed = type("V", (), {"version": version})()
                self.is_auto_installed = auto
                self._pkg = type("P", (), {"current_state": 6})()

        backend = object.__new__(ProductionAptBackend)
        backend.pkg = type("Pkg", (), {"CURSTATE_INSTALLED": 6})()
        backend.apt_policy = sample_policy()["apt"]
        backend.holds = lambda cache: []
        backend.sources_hash = lambda: "d" * 64
        backend.require_clean_dpkg = lambda: None

        # Refresh failure after apt-get update runs must raise DefiniteFailure (not EffectNotStarted).
        refresh_baseline = {"aptSourcesSha256": "d" * 64, "dpkgStatusSha256": "e" * 64, "holds": []}
        backend.inspect_refresh = lambda: dict(refresh_baseline)
        with mock.patch("production_apt.run", side_effect=Rejected("commandFailed")):
            with self.assertRaises(DefiniteFailure):
                backend.perform_refresh({"baseline": refresh_baseline})

        # Upgraded auto-installed library package must have apt-mark auto restored alongside added packages.
        pkg_rows = [
            {"name": "libssl3t64", "installedVersion": "3.0-1", "candidateVersion": "3.0-2", "held": False, "effect": "upgrade"},
            {"name": "curl", "installedVersion": "8.0-1", "candidateVersion": "8.0-2", "held": False, "effect": "upgrade"},
            {"name": "libextra1", "installedVersion": None, "candidateVersion": "1.0-1", "held": False, "effect": "add"},
        ]
        pkg_baseline = {"aptSourcesSha256": "d" * 64, "dpkgStatusSha256": "e" * 64, "holds": [], "packages": pkg_rows}
        backend.inspect_packages = lambda targets: dict(pkg_baseline)
        pre_cache = {"libssl3t64": _FakePkg("3.0-1", True), "curl": _FakePkg("8.0-1", False)}
        post_cache = {
            "libssl3t64": _FakePkg("3.0-2", True),
            "curl": _FakePkg("8.0-2", False),
            "libextra1": _FakePkg("1.0-1", True),
        }
        caches = iter([pre_cache, post_cache])
        backend._open_readonly_cache = lambda: next(caches)
        calls = []
        with mock.patch("production_apt.run", side_effect=lambda cmd, **kw: calls.append(cmd) or ""):
            backend.perform_packages({"targets": ["libssl3t64", "curl"], "baseline": pkg_baseline})
        self.assertEqual(2, len(calls))
        self.assertEqual(["/usr/bin/apt-mark", "auto", "--", "libextra1", "libssl3t64"], calls[1])

    def test_local_probe_handles_http_exception_cleanly(self):
        import http.client
        from production_host import ProductionHost
        from unittest import mock

        host = object.__new__(ProductionHost)
        host.allowed_local_probes = {"http://127.0.0.1:8080/healthz"}
        fake_conn = mock.MagicMock()
        fake_conn.getresponse.side_effect = http.client.BadStatusLine("garbage")
        with mock.patch("http.client.HTTPConnection", return_value=fake_conn):
            res = host.local_probe("http://127.0.0.1:8080/healthz")
        self.assertFalse(res["ok"])
        self.assertIsNone(res["statusCode"])
        self.assertIn("garbage", res["detail"])


if __name__ == "__main__":
    unittest.main()
