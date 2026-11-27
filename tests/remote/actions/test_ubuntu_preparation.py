from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import lzma
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[3] / "scripts" / "Prepare-UbuntuPackageTest.py"
SPEC = importlib.util.spec_from_file_location("ubuntu_preparation", SOURCE)
preparation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preparation)


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 11, 12, tzinfo=timezone.utc)
        self.fingerprint = "A" * 40
        self.version = "2026.10.12-0ubuntu0.24.04.1"
        self.record = ("Package: distro-info-data\nVersion: " + self.version + "\nArchitecture: all\n"
                       "Filename: pool/main/d/distro-info-data/distro-info-data_" + self.version + "_all.deb\n"
                       "Size: 100\nSHA256: " + "b" * 64 + "\nDescription: release data\n")
        self.index = lzma.compress(self.record.encode())
        self.status = ("[GNUPG:] GOODSIG 123 Ubuntu Archive\n[GNUPG:] VALIDSIG " + self.fingerprint +
                       " 2026-11-11 " + str(int(self.now.timestamp())) + " 0 4 0 1 10 01 " + self.fingerprint + "\n")

    def release(self, **overrides):
        fields = {"Origin": "Ubuntu", "Label": "Ubuntu", "Suite": "noble-updates", "Codename": "noble",
                  "Date": "Wed, 11 Nov 2026 11:00:00 UTC", "Valid-Until": "Wed, 18 Nov 2026 11:00:00 UTC",
                  "Architectures": "amd64 arm64", "Components": "main universe",
                  "SHA256": "\n " + hashlib.sha256(self.index).hexdigest() + " " + str(len(self.index)) +
                            " main/binary-amd64/Packages.xz"}
        fields.update(overrides)
        body = "\n".join(key + ": " + value for key, value in fields.items() if value is not None) + "\n"
        return ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + body +
                "-----BEGIN PGP SIGNATURE-----\nplaceholder\n-----END PGP SIGNATURE-----\n").encode()

    def test_authenticated_release_binds_exact_index_and_short_profile_expiry(self):
        result = preparation.release_metadata(self.release(), self.status, self.now)
        self.assertEqual(hashlib.sha256(self.index).hexdigest(), result["indexSha256"])
        self.assertEqual(len(self.index), result["indexBytes"])
        self.assertEqual(self.fingerprint, result["signerFingerprint"])
        self.assertEqual(self.now + timedelta(hours=24), result["expiresAt"])
        missing_expiry = preparation.release_metadata(self.release(**{"Valid-Until": None}), self.status, self.now)
        self.assertIsNone(missing_expiry["validUntil"])

    def test_signature_errors_weak_hash_missing_or_multiple_identity_are_rejected(self):
        cases = ["", self.status.replace(" 1 10 01 ", " 1 2 01 "), self.status + self.status,
                 self.status + "[GNUPG:] BADSIG 123 wrong\n", self.status + "[GNUPG:] EXPKEYSIG 123 old\n",
                 self.status.replace(self.fingerprint, "not-a-fingerprint"), self.status.replace(self.fingerprint, "A" * 41),
                 self.status + "[GNUPG:] KEYEXPIRED 123\n", self.status.replace(" 10 01 ", " 10 00 ")]
        for status in cases:
            with self.subTest(status=status), self.assertRaises(preparation.PreparationError):
                preparation.release_metadata(self.release(), status, self.now)

    def test_verified_keyring_is_bound_before_signature_and_drift_is_rejected(self):
        for after in (b"original-keyring", b"changed-keyring"):
            events = []
            contents = iter((b"original-keyring", after))
            def safe_bytes(path, limit):
                self.assertEqual((preparation.KEYRING, preparation.MAX_ARCHIVE), (path, limit))
                events.append("read-keyring")
                return next(contents)
            def command(arguments, limit):
                executable = arguments[0].rsplit("/", 1)[-1]
                events.append(executable)
                return {"dpkg-query": ("ubuntu-keyring: " + str(preparation.KEYRING)).encode(),
                        "dpkg": b"", "gpgv": self.status.encode()}[executable]
            host = SimpleNamespace(root_path=Mock(), safe_bytes=safe_bytes)
            with self.subTest(after=after), patch.dict(sys.modules, {"linux_host": host}), \
                    patch.object(preparation, "command_bytes", side_effect=command) as native:
                if after == b"original-keyring":
                    status, checksum = preparation.verify_release_signature(Path("InRelease"))
                    self.assertEqual(self.status, status)
                    self.assertEqual(hashlib.sha256(b"original-keyring").hexdigest(), checksum)
                else:
                    with self.assertRaisesRegex(preparation.PreparationError, "keyringChangedDuringVerification"):
                        preparation.verify_release_signature(Path("InRelease"))
                native.assert_any_call(["/usr/bin/gpgv", "--status-fd", "1", "--keyring",
                                        str(preparation.KEYRING), "InRelease"], 65536)
            self.assertEqual(["dpkg-query", "dpkg", "read-keyring", "gpgv", "read-keyring"], events)

    def test_invalid_keyring_owner_or_package_integrity_stops_before_hash_and_signature(self):
        for owner, verification in ((b"other-package: keyring", b""),
                                    (("ubuntu-keyring: " + str(preparation.KEYRING)).encode(), b"modified keyring")):
            host = SimpleNamespace(root_path=Mock(), safe_bytes=Mock())
            with self.subTest(owner=owner), patch.dict(sys.modules, {"linux_host": host}), \
                    patch.object(preparation, "command_bytes", side_effect=(owner, verification)) as native, \
                    self.assertRaisesRegex(preparation.PreparationError, "keyringProvenanceRejected"):
                preparation.verify_release_signature(Path("InRelease"))
            host.safe_bytes.assert_not_called()
            self.assertTrue(all(call.args[0][0] != "/usr/bin/gpgv" for call in native.call_args_list))

    def test_release_wrong_origin_stale_future_expired_or_unbound_hash_fails(self):
        cases = [{"Origin": "Other"}, {"Suite": "noble-backports"}, {"Codename": "jammy"},
                 {"Date": "Wed, 01 Nov 2026 11:00:00 UTC"}, {"Date": "Wed, 11 Nov 2026 13:00:00 UTC"},
                 {"Valid-Until": "Wed, 11 Nov 2026 10:00:00 UTC"}, {"SHA256": "\n " + "b" * 64 + " 42 other"},
                 {"SHA256": "\n " + "b" * 64 + " 999999999 main/binary-amd64/Packages.xz"}]
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(preparation.PreparationError):
                preparation.release_metadata(self.release(**changes), self.status, self.now)

    def test_exact_package_record_and_original_archive_hash_are_selected(self):
        selected = preparation.package_record(self.index, self.version)
        self.assertEqual("distro-info-data", selected["Package"])
        self.assertEqual("b" * 64, selected["SHA256"])
        for data in [self.record + "\n" + self.record,
                     self.record.replace("Architecture: all", "Architecture: amd64"),
                     self.record.replace("Size: 100", "Size: 999999999"),
                     self.record.replace("pool/main/d/distro-info-data/", "pool/main/d/../"),
                     self.record.replace("_all.deb", "_other_all.deb"),
                     self.record + "Essential: yes\n", self.record + "Protected: yes\n",
                     self.record + "essential: yes\n", self.record + "protected: yes\n",
                     self.record + "SHA256: " + "c" * 64 + "\n"]:
            with self.subTest(data=data), self.assertRaises(preparation.PreparationError):
                preparation.package_record(lzma.compress(data.encode()), self.version)

    def test_index_decompression_is_bounded_and_trailing_members_rejected(self):
        with patch.object(preparation, "MAX_INDEX_CONTENT", 100):
            with self.assertRaises(preparation.PreparationError):
                preparation.package_record(self.index, self.version)
        with self.assertRaises(preparation.PreparationError):
            preparation.package_record(self.index + lzma.compress(b"extra"), self.version)

    def test_long_unrelated_record_does_not_change_strict_target_field_limits(self):
        unrelated = ("Package: unrelated-kernel-meta\nVersion: 1\nArchitecture: amd64\nDepends: "
                     + "x" * 11194 + "\nDescription: unrelated package\n")
        content = unrelated + "\n" + self.record + "\n" + unrelated.replace("kernel-meta", "toolchain-meta")
        self.assertEqual(self.version, preparation.package_record(lzma.compress(content.encode()), self.version)["Version"])
        for target in (self.record + "Long-Field: " + "x" * 8192 + "\n",
                       self.record + "package: distro-info-data\n",
                       self.record.replace("Package:", "package:"),
                       self.record.replace("Package: distro-info-data", "Package: Distro-Info-Data"),
                       self.record + "\n" + self.record):
            with self.subTest(target=target[:100]), self.assertRaises(preparation.PreparationError):
                preparation.package_record(lzma.compress((unrelated + "\n" + target).encode()), self.version)

    def test_duplicate_target_cannot_hide_in_line_endings_or_noncanonical_identity(self):
        variants = (self.record.replace("\n", "\r\n"), self.record.replace("\n", "\r"),
                    self.record.replace("Version:", "version:"),
                    self.record.replace("Version: " + self.version + "\n", ""),
                    self.record.replace("Version: " + self.version, "Version: invalid version"),
                    self.record.replace("Package:", "package:"))
        for duplicate in variants:
            with self.subTest(duplicate=repr(duplicate[:100])), self.assertRaises(preparation.PreparationError):
                preparation.package_record(lzma.compress((self.record + "\n" + duplicate).encode()), self.version)
        self.assertEqual(self.version, preparation.package_record(
            lzma.compress(self.record.replace("\n", "\r\n").encode()), self.version)["Version"])

    @staticmethod
    def tar(entries):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as archive:
            for name, content, kind in entries:
                item = tarfile.TarInfo(name)
                item.mode = 0o644
                item.uid = item.gid = 0
                item.type = kind
                item.size = len(content) if kind == tarfile.REGTYPE else 0
                item.linkname = "/etc/passwd" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
                archive.addfile(item, io.BytesIO(content) if kind == tarfile.REGTYPE else None)
        return data.getvalue()

    def test_archive_audit_never_extracts_and_rejects_links_paths_or_control_scripts(self):
        data = self.tar([("./usr/share/distro-info/ubuntu.csv", b"test", tarfile.REGTYPE)])
        self.assertEqual({"/usr/share/distro-info/ubuntu.csv": b"test"}, preparation.audit_tar(data, False))
        bad = [("./etc/config", b"x", tarfile.REGTYPE), ("../usr/share/distro-info/a", b"x", tarfile.REGTYPE),
               ("/usr/share/distro-info/a", b"x", tarfile.REGTYPE),
               ("./usr/share/distro-info/a", b"", tarfile.SYMTYPE),
               ("./usr/share/distro-info/a", b"", tarfile.LNKTYPE),
               ("./usr/share/distro-info/nested", b"", tarfile.DIRTYPE),
               ("./usr/share/distro-info/nested/data.csv", b"x", tarfile.REGTYPE)]
        for entry in bad:
            with self.subTest(entry=entry), self.assertRaises(preparation.PreparationError):
                preparation.audit_tar(self.tar([entry]), False)
        for name in ("postinst", "triggers", "conffiles"):
            with self.subTest(name=name), self.assertRaises(preparation.PreparationError):
                preparation.audit_tar(self.tar([(name, b"x", tarfile.REGTYPE)]), True)
        with self.assertRaises(preparation.PreparationError):
            preparation.audit_tar(data + b"trailing", False)

    def test_payload_manifest_requires_every_regular_file_and_no_extra_or_duplicate(self):
        payload = {"/usr/share/distro-info/ubuntu.csv": b"test"}
        control = ("Package: distro-info-data\nVersion: " + self.version + "\nArchitecture: all\n").encode()
        manifest = (hashlib.md5(b"test", usedforsecurity=False).hexdigest() + "  usr/share/distro-info/ubuntu.csv\n").encode()
        controls = {"control": control, "md5sums": manifest}
        preparation.review_controls(controls, payload, self.version)
        preparation.review_controls(controls | {"control": control + b"Breaks: distro-info (<< 1.0~)\n"}, payload, self.version)
        for changes in ({"md5sums": b""}, {"md5sums": manifest + manifest},
                        {"md5sums": manifest.replace(b"ubuntu.csv", b"other.csv")},
                        {"control": control + b"essential: yes\n"}, {"control": control + b"conffiles: /etc/config\n"},
                        {"control": control + b"Depends: curl\n"}, {"control": control + b"Breaks: unrelated\n"}):
            with self.subTest(changes=changes), self.assertRaises(preparation.PreparationError):
                preparation.review_controls(controls | changes, payload, self.version)

    def test_profile_publication_is_atomic_non_overwriting_and_retains_evidence(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            root = Path(directory)
            destination = root / "profile.json"
            # Windows sandbox denies hardlinks; mock that POSIX boundary, keeping file writes real.
            with patch.object(preparation.os, "O_DIRECTORY", 0, create=True), \
                    patch.object(preparation.os, "open", return_value=999), \
                    patch.object(preparation.os, "fsync"), patch.object(preparation.os, "close"), \
                    patch.object(preparation.os, "link") as link:
                preparation.publish_profile(root, destination, b'{"profile":"verified"}')
            self.assertEqual(b'{"profile":"verified"}', (root / "profile.candidate.json").read_bytes())
            link.assert_called_once_with(root / "profile.candidate.json", destination, follow_symlinks=False)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            root = Path(directory)
            destination = root / "profile.json"
            destination.write_bytes(b"existing")
            with patch.object(preparation.os, "link", side_effect=FileExistsError), self.assertRaises(FileExistsError):
                preparation.publish_profile(root, destination, b"replacement")
            self.assertEqual(b"existing", destination.read_bytes())
            self.assertEqual(b"replacement", (root / "profile.candidate.json").read_bytes())

    def test_only_fresh_archive_partial_is_owned_by_apt_with_private_permissions(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            root = Path(directory)
            parent = root / "cache" / "archives"
            parent.mkdir(parents=True)
            account = SimpleNamespace(pw_name="_apt", pw_uid=42)
            modules = {"pwd": SimpleNamespace(getpwnam=Mock(return_value=account)),
                       "linux_host": SimpleNamespace(root_path=Mock())}
            with patch.dict(sys.modules, modules), \
                    patch.object(preparation.os, "O_DIRECTORY", 0x10000, create=True), \
                    patch.object(preparation.os, "O_NOFOLLOW", 0x20000, create=True), \
                    patch.object(preparation.os, "open", return_value=999) as opened, \
                    patch.object(preparation.os, "fchown", create=True) as owner, \
                    patch.object(preparation.os, "fchmod", create=True) as mode, \
                    patch.object(preparation.os, "fstat", return_value=SimpleNamespace(st_uid=42, st_gid=0, st_mode=stat.S_IFDIR | 0o700)), \
                    patch.object(preparation.os, "close") as closed:
                preparation.prepare_archive_partial(root)
                self.assertTrue((parent / "partial").is_dir())
                modules["pwd"].getpwnam.assert_called_once_with("_apt")
                modules["linux_host"].root_path.assert_called_once_with(parent, True)
                opened.assert_called_once_with(parent / "partial", preparation.os.O_RDONLY | 0x30000)
                owner.assert_called_once_with(999, 42, 0)
                mode.assert_called_once_with(999, 0o700)
                closed.assert_called_once_with(999)
                with self.assertRaises(FileExistsError):
                    preparation.prepare_archive_partial(root)
                owner.assert_called_once()

    def test_missing_or_root_apt_identity_cannot_change_directory_ownership(self):
        for account in (None, SimpleNamespace(pw_name="_apt", pw_uid=0), SimpleNamespace(pw_name="other", pw_uid=42)):
            with self.subTest(account=account), patch.dict(sys.modules, {
                    "pwd": SimpleNamespace(getpwnam=Mock(return_value=account, side_effect=KeyError if account is None else None)),
                    "linux_host": SimpleNamespace(root_path=Mock())}), \
                    patch.object(preparation.os, "fchown", create=True) as owner, \
                    self.assertRaises(preparation.PreparationError):
                preparation.prepare_archive_partial(Path("unused-profile"))
            owner.assert_not_called()

    def test_only_successful_offline_resolution_can_publish_without_installing(self):
        events = []
        backend = Mock()
        backend.apt.Cache.return_value.update.side_effect = lambda *args, **kwargs: events.append("private-update") or True
        backend.inspect.side_effect = lambda: events.append("exact-resolve")
        constructor = Mock(return_value=backend)
        modules = {"ubuntu_backend": SimpleNamespace(UbuntuBackend=constructor),
                   "ubuntu_policy": SimpleNamespace(validate_policy=lambda _: events.append("expiry-recheck")),
                   "apt.progress.base": SimpleNamespace(AcquireProgress=lambda: None),
                   "contract": SimpleNamespace(canonical=lambda _: b"profile")}
        profile, host, root = {}, object(), Path("private-profile")
        with patch.dict(sys.modules, modules), patch.object(preparation, "publish_profile", side_effect=lambda *args: events.append("publish")) as publish:
            preparation.qualify_and_publish(host, profile, root, root / "profile.json", root / "sources.list")
            self.assertEqual(["private-update", "exact-resolve", "expiry-recheck", "publish"], events)
            constructor.assert_called_once_with(host, policy_override=profile)
            backend.apt.Cache.return_value.update.assert_called_once_with(None, sources_list=str(root / "sources.list"))
            backend.apt.Cache.return_value.commit.assert_not_called()
            events.clear()
            publish.reset_mock()
            backend.inspect.side_effect = preparation.PreparationError("unqualifiedTransaction")
            with self.assertRaises(preparation.PreparationError):
                preparation.qualify_and_publish(host, profile, root, root / "profile.json", root / "sources.list")
            publish.assert_not_called()
            backend.apt.Cache.return_value.update.side_effect = None
            backend.apt.Cache.return_value.update.return_value = False
            backend.inspect.reset_mock()
            with self.assertRaises(preparation.PreparationError):
                preparation.qualify_and_publish(host, profile, root, root / "profile.json", root / "sources.list")
            backend.inspect.assert_not_called()
            publish.assert_not_called()

    def test_native_signature_failure_or_oversized_output_is_not_accepted(self):
        for output, code in ((b"[GNUPG:] BADSIG", 1), (b"x" * 17, 0)):
            process = Mock(stdout=io.BytesIO(output))
            process.wait.return_value = code
            process.poll.return_value = code
            with self.subTest(code=code), patch.object(preparation.subprocess, "Popen", return_value=process), \
                    self.assertRaises(preparation.PreparationError):
                preparation.command_bytes(["/usr/bin/gpgv", "--status-fd", "1", "test"], 16)

    def test_https_boundary_refuses_redirects_cross_host_and_total_budget_overflow(self):
        class Response:
            status = 200
            def getheader(self, name):
                return {"Content-Length": "4", "Content-Encoding": "identity"}.get(name)
            def read(self, count):
                data = getattr(self, "data", b"data")[:count]
                self.data = b""
                return data
        class Connection:
            sock = None
            def __init__(self, *args, **kwargs): pass
            def request(self, method, path, headers): pass
            def getresponse(self): return Response()
            def close(self): pass
        url = "https://archive.ubuntu.com/ubuntu/dists/noble-updates/InRelease"
        with patch.object(preparation.http.client, "HTTPSConnection", Connection):
            self.assertEqual(b"data", preparation.fetch(url, 4, preparation.Budget(4), 4))
            for invalid in [url.replace("https:", "http:"), url.replace("archive.ubuntu.com", "example.com"),
                            url + "?redirect=true", "https://user:pass@archive.ubuntu.com/ubuntu/a"]:
                with self.subTest(invalid=invalid), self.assertRaises(preparation.PreparationError):
                    preparation.fetch(invalid, 4, preparation.Budget(4))
            with self.assertRaises(preparation.PreparationError):
                preparation.fetch(url, 4, preparation.Budget(3))
            with patch.object(Response, "status", 302), self.assertRaises(preparation.PreparationError):
                preparation.fetch(url, 4, preparation.Budget(4))

    def test_default_plan_does_not_start_native_process_or_network(self):
        with patch.object(preparation, "apply", side_effect=AssertionError("apply called")), \
                patch.object(preparation, "fetch", side_effect=AssertionError("network called")), \
                patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(0, preparation.main([]))


if __name__ == "__main__":
    unittest.main()
