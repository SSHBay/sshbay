import importlib.util
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).parents[3] / "src/remote/checks/fixture_http.py"
spec = importlib.util.spec_from_file_location("checks_fixture", SOURCE)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
install_spec = importlib.util.spec_from_file_location("checks_install", SOURCE.with_name("install.py"))
installer = importlib.util.module_from_spec(install_spec)
with patch.dict(sys.modules, pwd=SimpleNamespace(getpwnam=lambda _name: SimpleNamespace(pw_uid=1000))):
    install_spec.loader.exec_module(installer)


class FixtureTests(unittest.TestCase):
    def test_modes_are_fixed_and_do_not_reflect_input(self):
        expected = {"healthy": (200, b"ready\n", 0), "wrong": (200, b"degraded\n", 0),
                    "timeout": (200, b"ready\n", 6), "error": (503, b"unavailable\n", 0)}
        for mode, value in expected.items():
            self.assertEqual(value, fixture.response_for(mode))
        self.assertEqual((503, b"unavailable\n", 0), fixture.response_for("secret-arbitrary-value"))

    def test_other_paths_do_not_read_fixture_mode(self):
        self.assertEqual((404, b"not-found\n", 0), fixture.route_response("/other", "healthy"))
        self.assertEqual((404, b"not-found\n", 0), fixture.route_response("/health?x=private", "healthy"))
        self.assertEqual((200, b"ready\n", 0), fixture.route_response("/health", "healthy"))

    def test_installation_refuses_wrong_guest_before_any_mutation(self):
        with patch.dict(installer.os.environ, {"WSL_DISTRO_NAME": "unrelated"}, clear=True), \
                patch.object(installer.os, "geteuid", return_value=0, create=True), \
                patch.object(installer, "read") as read, patch.object(Path, "mkdir") as mkdir:
            with self.assertRaises(ValueError):
                installer.main()
            read.assert_not_called()
            mkdir.assert_not_called()

    def test_existing_resources_port_collision_and_active_action_stop_before_write(self):
        identifier = "b" * 32
        ready = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=33)
        def contents(path, _limit=32768):
            if path.name in ("sshbay-ssh-test", "sshbay-ssh-test-ready"):
                return (identifier + "\n").encode()
            if path.name == "machine-id":
                return b"a" * 32
            return b"source"
        for refusal in ("existing", "port", "action"):
            with self.subTest(refusal=refusal), \
                    patch.dict(installer.os.environ, {"WSL_DISTRO_NAME": "SSHBay-SSH-Test"}, clear=True), \
                    patch.object(installer.os, "geteuid", return_value=0, create=True), \
                    patch.object(sys, "argv", ["install.py", identifier]), \
                    patch.object(installer, "__file__", f"/root/sshbay-checks-install-{identifier}/install.py"), \
                    patch.object(installer, "root_path", return_value=ready), \
                    patch.object(installer, "read", side_effect=contents), \
                    patch.object(installer, "require_new_unit"), \
                    patch.object(Path, "exists", return_value=refusal == "existing"), \
                    patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(Path, "mkdir") as mkdir, \
                    patch.object(installer.socket, "socket") as socket, \
                    patch.object(installer.sqlite3, "connect") as database, \
                    patch.object(installer.subprocess, "run") as process:
                if refusal == "port":
                    socket.return_value.__enter__.return_value.bind.side_effect = OSError("Port in use")
                database.return_value.__enter__.return_value.execute.return_value.fetchone.return_value = (1,)
                with self.assertRaises((ValueError, OSError)):
                    installer.main()
                mkdir.assert_not_called()
                process.assert_not_called()

    def test_existing_vendor_transient_alias_and_dropin_units_are_refused(self):
        for path in ("/usr/lib/systemd/system/sshbay-checks-http.service",
                     "/run/systemd/transient/sshbay-checks-http.service",
                     "/etc/systemd/system/sshbay-checks-http.service.d",
                     "/run/systemd/system/sshbay-.service.d",
                     "/usr/lib/systemd/system/service.d"):
            with patch.object(Path, "exists", autospec=True, side_effect=lambda candidate: candidate == Path(path)), \
                    patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(installer, "unit_state") as inspect, self.assertRaises(ValueError):
                installer.require_new_unit()
            inspect.assert_not_called()
        for properties in ({"LoadState": "loaded", "FragmentPath": "/vendor/unit", "DropInPaths": "", "Names": "alias.service"},
                           {"LoadState": "not-found", "FragmentPath": "", "DropInPaths": "", "Names": "alias.service"}):
            with patch.object(Path, "exists", return_value=False), patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(installer, "unit_state", return_value=properties), self.assertRaises(ValueError):
                installer.require_new_unit()


if __name__ == "__main__":
    unittest.main()
