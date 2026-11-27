from pathlib import Path
from contextlib import ExitStack
import io
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))
from apt_backend import validate_transaction
from contract import PACKAGE, Rejected
from linux_host import LinuxHost, root_path, run


class BoundaryTests(unittest.TestCase):
    def test_transaction_rejects_holds_additions_removals_and_downgrades(self):
        row = {"name": PACKAGE, "installedVersion": "1.0", "candidateVersion": "2.0",
               "held": False, "effect": "upgrade"}
        validate_transaction([row])
        candidates = [[], [row, row], [row | {"held": True}], [row | {"effect": "add"}],
                      [row | {"effect": "remove"}], [row | {"effect": "downgrade"}],
                      [row | {"name": "openssh-server"}], [row | {"candidateVersion": "3.0"}],
                      [row | {"installedVersion": None}]]
        for candidate in candidates:
            with self.subTest(candidate=candidate), self.assertRaises(Rejected):
                validate_transaction(candidate)

    def test_subprocess_stdout_and_stderr_share_a_bound(self):
        self.assertEqual(["ready"], run([sys.executable, "-c", "print('ready')"]).splitlines())
        with self.assertRaisesRegex(Rejected, "commandOutputLimit"):
            run([sys.executable, "-c", "import sys; sys.stderr.write('x'*200000)"], output_limit=1024)

    def test_subprocess_timeout_is_bounded(self):
        with self.assertRaisesRegex(Rejected, "commandTimeout"):
            run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.1)

    def test_root_paths_reject_symlinks_and_group_writable_ancestors(self):
        import stat
        from types import SimpleNamespace
        for mode, uid in ((stat.S_IFLNK | 0o755, 0), (stat.S_IFDIR | 0o775, 0),
                          (stat.S_IFDIR | 0o755, 1000)):
            with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=mode, st_uid=uid)):
                with self.assertRaisesRegex(Rejected, "unsafePath"):
                    root_path(Path.cwd() / "child")

    def test_worker_lock_retries_contention_but_frontend_does_not_wait(self):
        fcntl = ModuleType("fcntl")
        fcntl.LOCK_EX, fcntl.LOCK_NB = 2, 4
        host = LinuxHost.__new__(LinuxHost)
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, {"fcntl": fcntl}))
            stack.enter_context(patch("linux_host.root_path"))
            stack.enter_context(patch("linux_host.os.O_NOFOLLOW", 0, create=True))
            stack.enter_context(patch("linux_host.os.open", return_value=42))
            close = stack.enter_context(patch("linux_host.os.close"))
            sleep = stack.enter_context(patch("linux_host.time.sleep"))
            with patch.object(fcntl, "flock", side_effect=[BlockingIOError(), None], create=True) as lock:
                with host.exclusive(wait_seconds=25):
                    self.assertEqual(2, lock.call_count)
                sleep.assert_called_once()
            sleep.reset_mock()
            with patch.object(fcntl, "flock", side_effect=BlockingIOError(), create=True) as lock:
                with self.assertRaisesRegex(Rejected, "hostBusy"):
                    with host.exclusive():
                        self.fail("A busy frontend request acquired the lock")
                self.assertEqual(1, lock.call_count)
                sleep.assert_not_called()
            self.assertEqual(2, close.call_count)

    def test_worker_lock_deadline_is_bounded_and_releases_descriptor(self):
        fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4)
        with patch.dict(sys.modules, {"fcntl": fcntl}), patch("linux_host.root_path"), \
                patch("linux_host.os.O_NOFOLLOW", 0, create=True), \
                patch("linux_host.os.open", return_value=42), patch("linux_host.os.close") as close, \
                patch.object(fcntl, "flock", side_effect=BlockingIOError(), create=True), \
                patch("linux_host.time.monotonic", side_effect=[100, 126]), \
                patch("linux_host.time.sleep") as sleep:
            with self.assertRaisesRegex(Rejected, "hostBusy"):
                with LinuxHost.__new__(LinuxHost).exclusive(wait_seconds=25):
                    self.fail("An expired worker wait acquired the lock")
            sleep.assert_not_called()
            close.assert_called_once_with(42)

    def test_internal_worker_and_recovery_failures_return_nonzero(self):
        import main
        for verb in ("--worker", "--recover"):
            with self.subTest(verb=verb), patch("main.trusted_modules", return_value=SOURCE), \
                    patch.object(sys, "argv", ["main.py", verb, "11111111-1111-4111-8111-111111111111"]), \
                    patch.object(sys, "path", list(sys.path)), patch("main.os.environ", {}), \
                    patch("main.os.umask"), patch("linux_host.LinuxHost"), patch("journal.Journal"), \
                    patch("service.ActionService") as service, patch("main.sys.stdout", new_callable=io.StringIO):
                service.return_value.worker.side_effect = Rejected("hostBusy")
                service.return_value.recover_unclaimed.side_effect = Rejected("jobStateUncertain")
                self.assertNotEqual(0, main.main())


if __name__ == "__main__":
    unittest.main()
