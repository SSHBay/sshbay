import importlib.util
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).parents[3] / "src/remote/checks/probe.py"
spec = importlib.util.spec_from_file_location("checks_probe", SOURCE)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"protocol": 1, "profile": "sshbay-checks-test-v1", "machineId": "a" * 32,
                       "distro": "SSHBay-SSH-Test",
                       "provisionId": "b" * 32, "account": "vpsreader", "origin": "http://127.0.0.1:40223",
                       "path": "/health", "service": "sshbay-checks-http.service",
                       "serviceSha256": "c" * 64, "probeSha256": "d" * 64,
                       "readyMarker": {"device": 1, "inode": 2, "ctimeNs": 3, "bytes": 33, "mode": 0o600}}
        self.identity = {"machineId": "a" * 32, "provisionId": "b" * 32, "readyProvisionId": "b" * 32,
                         "account": "vpsreader", "distro": "SSHBay-SSH-Test"}
        self.request = {"machineId": "a" * 32, "expectedStatus": 200, "expectedBody": "ready", "timeoutMs": 1000}

    def test_policy_requires_exact_endpoint_profile_and_identity(self):
        probe.validate_policy(self.policy, self.identity)
        for key, value in (("origin", "http://169.254.169.254"), ("path", "/other"), ("account", "root"),
                           ("machineId", "f" * 32), ("provisionId", "f" * 32), ("service", "ssh.service"), ("distro", "Ubuntu")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                probe.validate_policy({**self.policy, key: value}, self.identity)
        with self.assertRaises(ValueError):
            probe.validate_policy(self.policy, {**self.identity, "readyProvisionId": "e" * 32})
        with self.assertRaises(ValueError):
            probe.validate_policy({**self.policy, "url": "http://other"}, self.identity)

    def test_request_is_only_bounded_typed_assertion(self):
        probe.validate_request(self.request)
        for key, value in (("expectedStatus", 302), ("timeoutMs", 99), ("timeoutMs", 5001),
                           ("expectedBody", "x" * 129), ("expectedBody", "line\n"), ("expectedBody", "bad\x85"), ("machineId", "other"),
                           ("expectedStatus", True)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                probe.validate_request({**self.request, key: value})
        with self.assertRaises(ValueError):
            probe.validate_request({**self.request, "url": "http://other"})

    def test_private_ready_attestation_works_without_ssh_environment_and_fails_on_drift(self):
        policy = {**self.policy, "probeSha256": hashlib.sha256(b"probe").hexdigest(),
                  "serviceSha256": hashlib.sha256(b"unit").hexdigest()}
        values = {probe.POLICY: json.dumps(policy).encode(), probe.CODE: b"probe", probe.UNIT: b"unit",
                  Path("/etc/machine-id"): b"a" * 32, Path("/etc/sshbay-ssh-test"): b"b" * 32}
        info = SimpleNamespace(st_dev=1, st_ino=2, st_ctime_ns=3, st_size=33, st_mode=stat.S_IFREG | 0o600)
        account = SimpleNamespace(getpwuid=lambda _uid: SimpleNamespace(pw_name="vpsreader"))
        properties = ("ActiveState=active\nSubState=running\nMainPID=123\nUser=vpsreader\n"
                      f"FragmentPath={probe.UNIT}\nDropInPaths=\nNeedDaemonReload=no\n").encode()
        with patch.dict(sys.modules, pwd=account), patch.dict(probe.os.environ, {}, clear=True), \
                patch.object(probe.os, "geteuid", return_value=1000, create=True), \
                patch.object(probe, "safe_bytes", side_effect=lambda path, _limit: values[path]), \
                patch.object(probe, "root_info", return_value=info), \
                patch.object(probe.subprocess, "Popen", return_value=FakeProcess(properties)):
            loaded, identity = probe.load_policy()
            self.assertEqual(policy, loaded)
            self.assertEqual("SSHBay-SSH-Test", identity["distro"])
            info.st_ctime_ns += 1
            with self.assertRaises(ValueError):
                probe.load_policy()

    def test_service_inspection_reads_bounded_output(self):
        wire = FakeProcess(b"x" * 8193)
        with patch.object(probe.subprocess, "Popen", return_value=wire), self.assertRaises(ValueError):
            probe.service_properties("sshbay-checks-http.service")
        self.assertEqual(8193, wire.stdout.read_limit)
        self.assertTrue(wire.killed)

    def test_valid_probe_checks_status_and_assertion_without_returning_body(self):
        result, wire = self.run_probe()
        self.assertEqual("passed", result["outcome"])
        self.assertEqual(200, result["statusCode"])
        self.assertEqual(("GET", "/health"), wire.request_args)
        self.assertNotIn('"body"', json.dumps(result))
        self.assertTrue(wire.closed)

    def test_wrong_status_redirect_wrong_body_invalid_encoding_and_overflow_fail(self):
        for status, body in ((500, b"ready"), (302, b"ready"), (200, b"private-wrong-value"),
                             (200, b"\xff"), (200, b"a" * 16385)):
            with self.subTest(status=status, size=len(body)):
                result, wire = self.run_probe(status, body)
                self.assertEqual("failed", result["outcome"])
                self.assertNotIn("private-wrong", json.dumps(result))
                self.assertEqual(1, wire.requests)

    def test_timeout_and_connection_loss_are_distinct(self):
        for error, outcome in ((TimeoutError(), "timeout"), (ConnectionRefusedError(), "unavailable")):
            result, _ = self.run_probe(error=error)
            self.assertEqual(outcome, result["outcome"])
            self.assertIsNone(result["statusCode"])

    def test_identity_mismatch_stops_before_network(self):
        with patch.object(probe, "load_policy", return_value=(self.policy, self.identity)), \
                patch.object(probe.http.client, "HTTPConnection") as network:
            with self.assertRaises(ValueError):
                probe.run_probe({**self.request, "machineId": "f" * 32})
            network.assert_not_called()

    def run_probe(self, status=200, body=b"ready", error=None):
        wire = FakeConnection(status, body, error)
        with patch.object(probe, "load_policy", return_value=(self.policy, self.identity)), \
                patch.object(probe.http.client, "HTTPConnection", return_value=wire) as network:
            result = probe.run_probe(self.request)
            network.assert_called_once_with("127.0.0.1", 40223, timeout=1.0)
        return result, wire


class FakeConnection:
    def __init__(self, status, body, error):
        self.status, self.body, self.error = status, body, error
        self.requests = 0
        self.closed = False

    def request(self, method, path, headers):
        self.requests += 1
        self.request_args = method, path
        if self.error:
            raise self.error

    def getresponse(self):
        return self

    def read(self, limit):
        return self.body[:limit]

    def close(self):
        self.closed = True


class FakeProcess:
    def __init__(self, output):
        self.stdout = FakeOutput(output)
        self.returncode = 0
        self.killed = False

    def communicate(self, **_kwargs):
        raise AssertionError("Unbounded process output was requested")

    def wait(self, **_kwargs):
        return self.returncode

    def poll(self):
        return None if self.stdout.tell() > 8192 else 0

    def kill(self):
        self.killed = True


class FakeOutput(io.BytesIO):
    def read(self, limit=-1):
        self.read_limit = limit
        return super().read(limit)


if __name__ == "__main__":
    unittest.main()
