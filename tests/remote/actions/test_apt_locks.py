from contextlib import ExitStack, contextmanager
from pathlib import Path
import stat
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))
from apt_backend import AptBackend
from contract import PACKAGE, Rejected


class AptLockTests(unittest.TestCase):
    def setUp(self):
        self.active, self.calls = set(), []
        self.package = SimpleNamespace(installed=SimpleNamespace(version="1.0"),
                                       candidate=SimpleNamespace(version="2.0"))
        owner = self

        class Cache:
            def __getitem__(self, name):
                return owner.package

            def __contains__(self, name):
                return name == PACKAGE

            def commit(self, *args):
                owner.assertEqual({"system", "lists"}, owner.active)
                owner.calls.append("commit")
                return True

            def update(self, *args, **kwargs):
                owner.assertEqual(set(), owner.active)
                owner.calls.append("update")
                owner.assertEqual("/etc/apt/sources.list.d/sshbay-qualification.list", kwargs["sources_list"])
                return True

            def open(self):
                owner.package.installed.version = "2.0"

        @contextmanager
        def lock(name):
            self.active.add(name)
            try:
                yield
            finally:
                self.active.remove(name)

        self.backend = AptBackend.__new__(AptBackend)
        self.backend.apt = SimpleNamespace(Cache=Cache)
        self.backend.pkg = SimpleNamespace(SystemLock=lambda: lock("system"), FileLock=lambda path: lock("lists"))
        self.baseline = {"repository": {"pinned": True}}

        def baseline(kind, cache):
            self.assertEqual({"system", "lists"}, self.active)
            self.calls.append("revalidate")
            return self.baseline

        self.backend.baseline = baseline
        self.backend.repository = lambda: self.baseline["repository"]
        self.manifest = {"kind": "packageUpdate", "baseline": self.baseline.copy()}
        progress = ModuleType("apt.progress.base")
        progress.AcquireProgress = progress.InstallProgress = lambda: None
        self.patches = [patch.dict(sys.modules, {"apt": ModuleType("apt"), "apt.progress": ModuleType("apt.progress"),
                                               "apt.progress.base": progress}),
                        patch("apt_backend.root_path"), patch("apt_backend.run", return_value=""),
                        patch("apt_backend.safe_bytes", return_value=b"2.0\n")]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

    def test_resolve_revalidate_and_commit_share_system_and_lists_locks(self):
        self.backend.perform(self.manifest)
        self.assertEqual(["revalidate", "commit"], self.calls)
        self.assertEqual(set(), self.active)

    def test_drift_rejects_before_commit(self):
        self.baseline = {"repository": {"pinned": False}}
        with self.assertRaisesRegex(Rejected, "evidenceChanged"):
            self.backend.perform(self.manifest)
        self.assertEqual(["revalidate"], self.calls)

    def test_refresh_releases_outer_lists_lock_before_python_apt_update_takes_it(self):
        self.backend.perform(self.manifest | {"kind": "aptRefresh"})
        self.assertEqual(["revalidate", "update"], self.calls)

    def test_inspection_disables_both_apt_binary_cache_outputs(self):
        config = {"Dir::Cache::pkgcache": "/var/cache/apt/pkgcache.bin",
                  "Dir::Cache::srcpkgcache": "/var/cache/apt/srcpkgcache.bin"}
        pkg = ModuleType("apt_pkg")
        pkg.config = SimpleNamespace(clear=lambda key: config.pop(key, None), set=config.__setitem__)
        pkg.init_config = pkg.init_system = lambda: None
        apt = ModuleType("apt")

        def cache():
            # These are the output paths read by libapt when it builds a cache.
            self.assertEqual("", config["Dir::Cache::pkgcache"])
            self.assertEqual("", config["Dir::Cache::srcpkgcache"])
            return object()

        apt.Cache = cache
        with patch.dict(sys.modules, {"apt": apt, "apt_pkg": pkg}):
            backend = AptBackend(object())
            backend.locks, backend.baseline = self.backend.locks, self.backend.baseline
            backend.inspect("aptRefresh")


class AptIndexTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path("/var/lib/apt/lists")
        self.path = self.directory / "_var_lib_sshbay-actions_repository_._Packages"
        self.target = "/var/lib/sshbay-actions/repository/Packages"
        self.sha = "a" * 64
        self.link = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0, st_dev=3,
                                    st_ino=4, st_mtime_ns=10, st_ctime_ns=11)
        self.regular = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_mtime_ns=20)
        self.backend = AptBackend.__new__(AptBackend)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.glob = self.stack.enter_context(patch.object(Path, "glob", return_value=[self.path]))
        self.lstat = self.stack.enter_context(patch.object(Path, "lstat", return_value=self.link))
        self.stack.enter_context(patch.object(Path, "stat", return_value=self.regular))
        self.readlink = self.stack.enter_context(patch("os.readlink", return_value=self.target))
        self.root_path = self.stack.enter_context(patch("apt_backend.root_path"))

        def file_hash(path):
            if path == self.path and stat.S_ISLNK(self.lstat.return_value.st_mode):
                raise Rejected("unsafePath")
            return self.sha

        self.file_hash = self.stack.enter_context(patch("apt_backend.file_hash", side_effect=file_hash))

    def test_pinned_file_repository_link_is_hashed_through_its_trusted_target(self):
        rows = self.backend.index_state(self.sha)
        self.assertEqual(1, len(rows))
        self.assertEqual({"name": self.path.name, "sha256": self.sha, "mtimeNs": 20,
                          "link": {"target": self.target, "device": 3, "inode": 4,
                                   "mtimeNs": 10, "ctimeNs": 11}}, rows[0])
        self.root_path.assert_called_once_with(self.directory, True)
        self.file_hash.assert_called_once_with(Path(self.target))

    def test_symlink_target_must_match_exact_absolute_repository_path(self):
        for target in ("/etc/shadow", "../../sshbay-actions/repository/Packages",
                       "/var/lib/sshbay-actions/repository/../repository/Packages",
                       "/var/lib/sshbay-actions/repository/././Packages",
                       "/var/lib/sshbay-actions/repository//Packages",
                       "/var/lib/./sshbay-actions/repository/Packages"):
            with self.subTest(target=target):
                self.readlink.return_value = target
                with self.assertRaisesRegex(Rejected, "unsafeIndexLink"):
                    self.backend.index_state(self.sha)
        self.file_hash.assert_not_called()

    def test_apt_dot_spelling_is_literal_evidence_but_hashes_the_fixed_canonical_file(self):
        self.readlink.return_value = "/var/lib/sshbay-actions/repository/./Packages"
        row = self.backend.index_state(self.sha)[0]
        self.assertEqual(self.readlink.return_value, row["link"]["target"])
        self.assertEqual(self.sha, row["sha256"])
        self.file_hash.assert_called_once_with(Path(self.target))

    def test_switching_between_allowed_spellings_during_hashing_rejects_evidence(self):
        self.readlink.side_effect = [self.target, "/var/lib/sshbay-actions/repository/./Packages"]
        with self.assertRaisesRegex(Rejected, "evidenceChanged"):
            self.backend.index_state(self.sha)

    def test_only_the_known_root_owned_index_link_is_allowed(self):
        for owner, name in ((1000, self.path.name), (0, "_var_lib_sshbay-actions_other_Packages")):
            with self.subTest(owner=owner, name=name):
                self.link.st_uid = owner
                self.glob.return_value = [self.directory / name]
                with self.assertRaisesRegex(Rejected, "unsafeIndexLink"):
                    self.backend.index_state(self.sha)
        self.file_hash.assert_not_called()

    def test_link_target_must_still_match_the_previously_bound_repository_hash(self):
        with self.assertRaisesRegex(Rejected, "repositoryPolicyChanged"):
            self.backend.index_state("b" * 64)

    def test_link_replacement_during_hashing_rejects_evidence(self):
        changed = SimpleNamespace(**vars(self.link) | {"st_ino": 5})
        self.lstat.side_effect = [self.link, changed]
        with self.assertRaisesRegex(Rejected, "evidenceChanged"):
            self.backend.index_state(self.sha)

    def test_ordinary_index_files_retain_the_regular_no_symlink_boundary(self):
        self.lstat.return_value = self.regular
        self.assertEqual([{"name": self.path.name, "sha256": self.sha, "mtimeNs": 20}],
                         self.backend.index_state(self.sha))
        self.file_hash.assert_called_once_with(self.path)
        self.readlink.assert_not_called()


if __name__ == "__main__":
    unittest.main()
