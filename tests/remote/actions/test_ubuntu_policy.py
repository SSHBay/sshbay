from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))
from contract import Rejected, decode_request, canonical
from ubuntu_policy import (PROFILE, PACKAGE, validate_policy, validate_file_triggers,
                           installed_controls, validate_payload_path, verify_platform)

NOW = datetime(2026, 11, 11, 12, tzinfo=timezone.utc)


def policy_fixture():
    return {"protocol": 1, "profile": PROFILE, "package": PACKAGE, "architecture": "all",
            "installedVersion": "0.72-0ubuntu0.24.04.1", "candidateVersion": "2026.10.12-0ubuntu0.24.04.1",
            "preparedAt": NOW.isoformat(), "expiresAt": (NOW + timedelta(hours=12)).isoformat(),
            "archive": {"file": "archive.deb", "sha256": "a" * 64, "bytes": 7836},
            "provenance": {"origin": "Ubuntu", "suite": "noble-updates", "codename": "noble", "component": "main",
                "archiveUrl": "https://archive.ubuntu.com/ubuntu/pool/main/d/distro-info-data/distro-info-data_2026.10.12-0ubuntu0.24.04.1_all.deb",
                "inReleaseSha256": "b" * 64, "packagesIndexSha256": "c" * 64, "keyringSha256": "d" * 64,
                "signerFingerprint": "A" * 40, "releaseDate": (NOW - timedelta(hours=1)).isoformat(), "validUntil": None},
            "payload": {"/usr/share/distro-info/ubuntu.csv": "e" * 64,
                        "/usr/share/doc/distro-info-data/copyright": "f" * 64},
            "controls": {"control": "a" * 64, "md5sums": "b" * 64},
            "installedControls": {"distro-info-data.list": "c" * 64, "distro-info-data.md5sums": "d" * 64},
            "aptHooksSha256": "e" * 64, "repositorySha256": "f" * 64}


class UbuntuPolicyTests(unittest.TestCase):
    def test_exact_profile_and_only_second_singleton_target(self):
        self.assertEqual(policy_fixture(), validate_policy(policy_fixture(), NOW))
        request = {"protocol": 1, "verb": "inspect", "machineId": "a" * 32,
                   "kind": "packageUpdate", "targets": [PACKAGE]}
        self.assertEqual([PACKAGE], decode_request(canonical(request))["targets"])
        for targets in ([PACKAGE, "sshbay-qualification-data"], ["curl"], []):
            with self.subTest(targets=targets), self.assertRaises(Rejected):
                decode_request(canonical(request | {"targets": targets}))
        with self.assertRaises(Rejected):
            decode_request(canonical(request | {"kind": "aptRefresh"}))

    def test_unknown_fields_wrong_identity_and_unsafe_versions_fail_closed(self):
        for changes in ({"extra": True}, {"protocol": True}, {"profile": "generic-ubuntu"},
                        {"package": "curl"}, {"architecture": "amd64"}, {"candidateVersion": "../bad"},
                        {"candidateVersion": policy_fixture()["installedVersion"]}):
            with self.subTest(changes=changes), self.assertRaises(Rejected):
                validate_policy(policy_fixture() | changes, NOW)

    def test_expiry_and_release_freshness_are_enforced(self):
        for field, value in (("expiresAt", NOW.isoformat()),
                             ("expiresAt", (NOW + timedelta(days=2)).isoformat()),
                             ("preparedAt", (NOW + timedelta(minutes=6)).isoformat())):
            with self.subTest(field=field, value=value), self.assertRaises(Rejected):
                validate_policy(policy_fixture() | {field: value}, NOW)
        for field, value in (("releaseDate", (NOW - timedelta(days=8)).isoformat()),
                             ("releaseDate", (NOW + timedelta(minutes=6)).isoformat()),
                             ("validUntil", (NOW + timedelta(hours=1)).isoformat())):
            value_policy = policy_fixture()
            value_policy["provenance"][field] = value
            with self.subTest(field=field), self.assertRaises(Rejected):
                validate_policy(value_policy, NOW)

    def test_provenance_cannot_change_archive_host_release_or_hash_chain(self):
        for key, value in (("origin", "Debian"), ("suite", "noble-backports"), ("codename", "jammy"),
                           ("component", "universe"), ("archiveUrl", "https://evil.invalid/package.deb"),
                           ("archiveUrl", "https://archive.ubuntu.com:443/ubuntu/pool/main/d/distro-info-data/x.deb"),
                           ("inReleaseSha256", "z" * 64), ("signerFingerprint", "abcd")):
            candidate = policy_fixture()
            candidate["provenance"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(Rejected):
                validate_policy(candidate, NOW)

    def test_payload_and_control_surface_are_closed(self):
        for value in ("/etc/ssh/sshd_config", "/usr/share/distro-info/../secret", "/usr/share/doc/another/copyright",
                      "usr/share/distro-info/ubuntu.csv", "/usr/share/distro-info//ubuntu.csv"):
            with self.subTest(value=value), self.assertRaises(Rejected):
                validate_payload_path(value)
        for key, change in (("controls", {"postinst": "a" * 64}),
                            ("installedControls", {"distro-info-data.triggers": "a" * 64}),
                            ("payload", {"/etc/passwd": "a" * 64})):
            candidate = policy_fixture()
            candidate[key].update(change)
            with self.subTest(key=key), self.assertRaises(Rejected):
                validate_policy(candidate, NOW)
        candidate = policy_fixture()
        candidate["controls"].pop("md5sums")
        with self.assertRaises(Rejected):
            validate_policy(candidate, NOW)

    def test_only_ubuntu_noble_amd64_guest_qualifies(self):
        with patch("ubuntu_policy.safe_bytes", return_value=b'ID=ubuntu\nVERSION_CODENAME=noble\n'), \
             patch("ubuntu_policy.run", return_value="amd64\n"):
            verify_platform()
        for os_release, architecture in ((b'ID=debian\nVERSION_CODENAME=noble\n', "amd64"),
                                          (b'ID=ubuntu\nVERSION_CODENAME=jammy\n', "amd64"),
                                          (b'ID=ubuntu\nVERSION_CODENAME=noble\n', "arm64")):
            with self.subTest(os_release=os_release, architecture=architecture), \
                 patch("ubuntu_policy.safe_bytes", return_value=os_release), \
                 patch("ubuntu_policy.run", return_value=architecture), self.assertRaises(Rejected):
                verify_platform()

    def test_file_trigger_receiver_on_payload_or_parent_is_rejected(self):
        paths = ["/usr/share/distro-info/ubuntu.csv", "/usr/share/doc/distro-info-data/copyright"]
        validate_file_triggers("/usr/share/man man-db/noawait\n", paths)
        for text in ("/usr/share/distro-info package/noawait\n", "/usr/share/doc doc-index\n",
                     "/usr/share/distro-info/ubuntu.csv exact\n", "malformed\n"):
            with self.subTest(text=text), self.assertRaises(Rejected):
                validate_file_triggers(text, paths)

    def test_installed_control_inventory_rejects_any_script_or_trigger(self):
        files = [Path("/var/lib/dpkg/info") / (PACKAGE + suffix) for suffix in (".list", ".md5sums")]
        with patch.object(Path, "glob", return_value=files), patch("ubuntu_policy.file_hash", return_value="a" * 64):
            self.assertEqual({file.name: "a" * 64 for file in files}, installed_controls())
        for suffix in (".preinst", ".postinst", ".prerm", ".postrm", ".conffiles", ".triggers"):
            with self.subTest(suffix=suffix), patch.object(Path, "glob", return_value=files + [Path(PACKAGE + suffix)]):
                with self.assertRaises(Rejected):
                    installed_controls()

    def test_second_profile_routes_independently_and_does_not_change_old_profile(self):
        from linux_host import LinuxHost
        host = LinuxHost.__new__(LinuxHost)
        with patch("ubuntu_backend.UbuntuBackend") as official, patch("apt_backend.AptBackend") as synthetic:
            host.inspect("packageUpdate", [PACKAGE])
            official.return_value.inspect.assert_called_once_with()
            synthetic.assert_not_called()
            host.inspect("aptRefresh", [])
            host.inspect("packageUpdate", ["sshbay-qualification-data"])
            self.assertEqual(2, synthetic.call_count)
            manifest = {"kind": "packageUpdate", "targets": [PACKAGE], "baseline": {}}
            host.perform(manifest)
            official.return_value.perform.assert_called_once_with(manifest)

    def test_official_evidence_is_distinct_and_explicit_about_hook_suppression(self):
        from test_service import FakeHost
        from service import ActionService
        host = FakeHost()
        host.baseline = {"profile": PROFILE, "packages": []}
        request = {"protocol": 1, "verb": "inspect", "machineId": host.machine,
                   "kind": "packageUpdate", "targets": [PACKAGE]}
        evidence = ActionService(host, None).inspect(request)["evidence"]
        self.assertEqual("ubuntu-package-v1", evidence["adapterVersion"])
        self.assertIn("hooks", " ".join(evidence["impact"]).lower())
        self.assertNotIn("No production workload or regular Ubuntu package is included.", evidence["impact"])
        with patch.object(host, "inspect", side_effect=Rejected("ubuntuProfileUnavailable")):
            blocked = ActionService(host, None).inspect(request)["evidence"]
            self.assertEqual("ubuntu-package-v1", blocked["adapterVersion"])
            self.assertEqual([], blocked["packages"])
            self.assertTrue(blocked["blockers"])

    def test_worker_distinguishes_proven_precommit_failure_from_uncertain_effect_without_retry(self):
        from contract import EffectNotStarted
        from test_service import FakeHost
        from service import ActionService
        for error, expected in ((EffectNotStarted("evidenceChanged"), "failed"),
                                (Rejected("commitInterrupted"), "unknown"),
                                (Rejected("verificationFailed"), "unknown")):
            with self.subTest(error=error):
                host, journal = FakeHost(), Mock()
                host.perform = Mock(side_effect=error)
                service = ActionService(host, journal, lambda: NOW)
                request = {"protocol": 1, "verb": "inspect", "machineId": host.machine,
                           "kind": "packageUpdate", "targets": [PACKAGE]}
                revision = service.inspect(request)["evidence"]["revision"]
                operation = "11111111-1111-4111-8111-111111111111"
                journal.claim.side_effect = [{"revision": revision, "expires_at": (NOW + timedelta(minutes=4)).isoformat()}, None]
                self.assertFalse(service.worker(operation))
                self.assertEqual(expected, journal.finish.call_args.args[1])
                diagnostic = json.loads(journal.finish.call_args.args[2])
                self.assertEqual(expected == "unknown", diagnostic["effectPossible"])
                self.assertEqual("preconditions" if expected == "failed" else "execution", diagnostic["stage"])
                self.assertTrue(service.worker(operation))
                self.assertEqual(1, host.perform.call_count)
                self.assertEqual(1, journal.finish.call_count)

    def test_existing_unknown_operation_is_neither_reclassified_nor_retried(self):
        from test_service import FakeHost
        from service import ActionService
        host, journal = FakeHost(), Mock()
        journal.claim.return_value = None  # Journal only claims Accepted once.
        host.perform = Mock()
        self.assertTrue(ActionService(host, journal).worker("11111111-1111-4111-8111-111111111111"))
        host.perform.assert_not_called()
        journal.finish.assert_not_called()

    def test_only_fixed_apt_owned_partial_leaf_is_exempt_from_root_ownership(self):
        from ubuntu_policy import archive_cache_state, ROOT_DIR
        owner = SimpleNamespace(pw_uid=42)
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=42, st_gid=0)
        with patch.dict(sys.modules, {"pwd": SimpleNamespace(getpwnam=lambda _: owner)}), \
             patch("ubuntu_policy.root_path") as parent, patch.object(Path, "lstat", return_value=info):
            result = archive_cache_state()
            self.assertEqual({"uid": 42, "gid": 0, "mode": 0o700}, result)
            parent.assert_called_once_with(ROOT_DIR / "cache" / "archives", True)
            for changes in ({"st_uid": 0}, {"st_uid": 1000}, {"st_gid": 42},
                            {"st_mode": stat.S_IFDIR | 0o755}, {"st_mode": stat.S_IFLNK | 0o700}):
                with self.subTest(changes=changes), patch.object(Path, "lstat", return_value=SimpleNamespace(**vars(info) | changes)), \
                     self.assertRaisesRegex(Rejected, "unsafeArchiveCache"):
                    archive_cache_state()
            owner.pw_uid = 0
            with self.assertRaisesRegex(Rejected, "unsafeArchiveCache"):
                archive_cache_state()

    def test_failure_diagnostics_are_bounded_allowlisted_and_never_include_raw_exception(self):
        from contract import ActionFailure, failure_detail
        detail = json.loads(failure_detail(ActionFailure("aptSandboxDisabled", "postConfiguration"), "execution", True))
        self.assertEqual({"protocol": 1, "stage": "postConfiguration", "code": "aptSandboxDisabled", "effectPossible": True}, detail)
        for error in (RuntimeError("secret-token=" + "x" * 2000), Rejected("secretToken"),
                      ActionFailure("secretToken", "secret-stage")):
            result = failure_detail(error, "execution", True)
            self.assertLess(len(result), 256)
            self.assertNotIn("secret", result)
            self.assertEqual("unexpectedFailure", json.loads(result)["code"])


if __name__ == "__main__":
    unittest.main()
