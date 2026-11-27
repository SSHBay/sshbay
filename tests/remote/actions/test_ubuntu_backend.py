from contextlib import ExitStack, contextmanager
from copy import deepcopy
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))
from contract import Rejected, digest
from ubuntu_policy import PACKAGE, PROFILE, ARCHIVE_PATH, HOOK_KEYS
from ubuntu_backend import UbuntuBackend, validate_transaction, verify_transition
from test_ubuntu_policy import policy_fixture, NOW


class UbuntuResolutionTests(unittest.TestCase):
    def setUp(self):
        self.policy = policy_fixture()
        self.row = {"name": PACKAGE, "installedVersion": self.policy["installedVersion"],
                    "candidateVersion": self.policy["candidateVersion"], "held": False, "effect": "upgrade"}
        self.package = SimpleNamespace(name=PACKAGE,
            installed=SimpleNamespace(version=self.policy["installedVersion"], architecture="all", record={}),
            candidate=SimpleNamespace(version=self.policy["candidateVersion"], architecture="all",
                record={"SHA256": self.policy["archive"]["sha256"]}, uri="file:" + ARCHIVE_PATH.as_posix()),
            _pkg=SimpleNamespace(current_state=6, selected_state=1), mark_install=Mock(),
            marked_upgrade=True, marked_delete=False, marked_downgrade=False, marked_install=False)
        self.cache = Mock()
        self.cache.__contains__ = lambda _, name: name == PACKAGE
        self.cache.__getitem__ = lambda _, name: self.package
        self.cache.broken_count = 0
        self.cache.get_changes.return_value = [self.package]
        self.backend = UbuntuBackend.__new__(UbuntuBackend)
        self.backend.policy = self.policy
        self.backend.pkg = SimpleNamespace(CURSTATE_INSTALLED=6, SELSTATE_HOLD=2,
                                          version_compare=lambda old, new: -1 if old != new else 0)

    def test_exact_upgrade_resolves_without_autodependencies_or_marks(self):
        self.assertEqual([self.row], self.backend.resolve(self.cache))
        self.package.mark_install.assert_called_once_with(auto_fix=False, auto_inst=False, from_user=False)

    def test_version_hold_essential_protected_architecture_and_effect_rejected(self):
        variants = [(self.package._pkg, "selected_state", 2), (self.package._pkg, "current_state", 4),
                    (self.package.installed, "version", "0.1"), (self.package.candidate, "version", "999"),
                    (self.package.candidate, "architecture", "amd64"), (self.package.installed, "architecture", "amd64"),
                    (self.package.candidate, "record", {"Essential": "yes"}),
                    (self.package.installed, "record", {"Protected": "yes"}),
                    (self.package.candidate, "record", {"Depends": "curl"}),
                    (self.package.candidate, "uri", "https://archive.ubuntu.com/archive.deb"),
                    (self.package, "marked_delete", True), (self.package, "marked_downgrade", True)]
        for obj, name, value in variants:
            before = getattr(obj, name)
            setattr(obj, name, value)
            with self.subTest(name=name, value=value), self.assertRaises(Rejected):
                self.backend.resolve(self.cache)
            setattr(obj, name, before)
        self.backend.pkg.version_compare = lambda *_: 1
        with self.assertRaises(Rejected):
            self.backend.resolve(self.cache)

    def test_extra_package_and_installs_removals_downgrades_fail_closed(self):
        for rows in ([], [self.row, self.row | {"name": "curl"}], [self.row | {"effect": "install"}],
                     [self.row | {"effect": "remove"}], [self.row | {"effect": "downgrade"}],
                     [self.row | {"held": True}], [self.row | {"installedVersion": None}]):
            with self.subTest(rows=rows), self.assertRaises(Rejected):
                validate_transaction(rows, self.policy)

    def test_only_reviewed_historical_breaks_relation_is_allowed(self):
        self.package.candidate.record["Breaks"] = "distro-info (<< 1.0~)"
        self.assertEqual([self.row], self.backend.resolve(self.cache))
        self.package.candidate.record["Breaks"] = "openssh-server"
        with self.assertRaises(Rejected):
            self.backend.resolve(self.cache)

    def test_consumed_profile_reports_no_eligible_update_before_old_control_hash(self):
        self.backend.override = False
        self.package.installed.version = self.policy["candidateVersion"]
        with patch("ubuntu_backend.load_policy", return_value=self.policy), \
             patch("ubuntu_backend.verify_artifacts"), \
             patch("ubuntu_backend.read_apt_hooks", return_value={}), \
             patch("ubuntu_backend.installed_controls", side_effect=Rejected("installedControlsChanged")):
            self.policy["aptHooksSha256"] = digest({})
            with self.assertRaisesRegex(Rejected, "noEligibleUpdate"):
                self.backend.baseline(self.cache)


class UbuntuTransitionTests(unittest.TestCase):
    def setUp(self):
        self.policy = policy_fixture()
        self.before = {"inventory": {PACKAGE: [self.policy["installedVersion"], "all", "ii "],
                                     "unrelated": ["1", "amd64", "hi "]},
                       "autoMarks": {PACKAGE: False, "unrelated": True}, "services": {"ssh": "same"}}
        self.after = {**self.before, "inventory": {**self.before["inventory"],
                     PACKAGE: [self.policy["candidateVersion"], "all", "ii "]}}

    def test_only_selected_version_changes(self):
        verify_transition(self.before, self.after, self.policy)

    def test_unrelated_version_removal_addition_hold_automark_service_drift_rejected(self):
        variants = [self.after | {"inventory": {PACKAGE: self.after["inventory"][PACKAGE]}},
                    self.after | {"inventory": self.after["inventory"] | {"new": ["1", "all", "ii "]}},
                    self.after | {"inventory": self.after["inventory"] | {"unrelated": ["2", "amd64", "hi "]}},
                    self.after | {"inventory": self.after["inventory"] | {"unrelated": ["1", "amd64", "ii "]}},
                    self.after | {"autoMarks": {PACKAGE: True, "unrelated": True}},
                    self.after | {"services": {"ssh": "restarted"}}]
        for value in variants:
            with self.subTest(value=value), self.assertRaisesRegex(Rejected, "verificationFailed"):
                verify_transition(self.before, value, self.policy)


class UbuntuExecutionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.active, self.calls = set(), []

        @contextmanager
        def lock(name):
            self.active.add(name)
            try:
                yield
            finally:
                self.active.remove(name)

        self.backend = UbuntuBackend.__new__(UbuntuBackend)
        self.backend.policy = policy_fixture()
        self.backend.pkg = SimpleNamespace(SystemLock=lambda: lock("system"), FileLock=lambda _: lock("lists"))
        self.cache = Mock()
        self.backend.apt = SimpleNamespace(Cache=lambda: self.cache)
        self.baseline = {"policySha256": "a" * 64, "aptConfigSha256": "d" * 64}
        self.backend.configuration = lambda: "d" * 64

        def baseline(cache):
            self.assertEqual({"system", "lists"}, self.active)
            self.calls.append("revalidate")
            self.backend.before = {"inventory": {}, "autoMarks": {}, "services": {}}
            return self.baseline

        def commit(*_):
            self.assertEqual({"system", "lists"}, self.active)
            self.calls.append("commit")
            return True

        def fetch(*args, **kwargs):
            self.assertEqual({"system", "lists"}, self.active)
            self.assertEqual({"allow_unauthenticated": False}, kwargs)
            self.calls.append("fetch")
            return None  # python-apt documents the fetch return as undefined.

        self.backend.baseline = baseline
        self.cache.commit.side_effect = commit
        self.cache.fetch_archives.side_effect = fetch
        self.backend.verify_post = lambda cache: self.calls.append("verify")
        self.stack.enter_context(patch("ubuntu_backend.root_path"))
        progress = ModuleType("apt.progress.base")
        progress.AcquireProgress = progress.InstallProgress = lambda: None
        self.stack.enter_context(patch.dict(sys.modules, {"apt.progress.base": progress}))
        self.manifest = {"kind": "packageUpdate", "targets": [PACKAGE], "baseline": self.baseline.copy()}

    def test_revalidation_commit_and_postconditions_share_system_and_lists_locks(self):
        self.backend.perform(self.manifest)
        self.assertEqual(["revalidate", "fetch", "commit", "verify"], self.calls)
        self.assertEqual(set(), self.active)

    def test_linux_host_inspect_then_perform_preserves_one_libapt_configuration(self):
        from linux_host import LinuxHost
        host = LinuxHost.__new__(LinuxHost)
        initializations = []

        def construct(_):
            initializations.append(True)
            if len(initializations) > 1:
                # libapt's static compressor cache survives a config reset, so
                # those lazily created keys disappear on a second construction.
                self.baseline = {"policySha256": "b" * 64}
            return self.backend

        with patch("ubuntu_backend.UbuntuBackend", side_effect=construct):
            baseline = host.inspect("packageUpdate", [PACKAGE])
            host.perform({"kind": "packageUpdate", "targets": [PACKAGE], "baseline": baseline})
        self.assertEqual(1, len(initializations))
        self.assertEqual(["revalidate", "revalidate", "fetch", "commit", "verify"], self.calls)

    def test_drift_never_reaches_commit(self):
        self.baseline = {"policySha256": "b" * 64}
        with self.assertRaisesRegex(Rejected, "evidenceChanged") as error:
            self.backend.perform(self.manifest)
        self.assertEqual("EffectNotStarted", type(error.exception).__name__)
        self.assertEqual(["revalidate"], self.calls)

    def test_commit_and_postcondition_errors_never_claim_no_effect(self):
        self.cache.commit.side_effect = Rejected("commitInterrupted")
        with self.assertRaisesRegex(Rejected, "commitInterrupted") as error:
            self.backend.perform(self.manifest)
        self.assertEqual("ActionFailure", type(error.exception).__name__)
        self.assertEqual("commit", error.exception.stage)
        self.cache.commit.side_effect = None
        self.cache.commit.return_value = True
        self.backend.verify_post = Mock(side_effect=Rejected("verificationFailed"))
        with self.assertRaisesRegex(Rejected, "verificationFailed") as error:
            self.backend.perform(self.manifest)
        self.assertEqual("ActionFailure", type(error.exception).__name__)

    def test_fetch_sandbox_fallback_stops_before_commit_and_has_bounded_stage(self):
        def fallback(*args, **kwargs):
            self.calls.append("fetch")
            self.backend.configuration = Mock(side_effect=Rejected("aptSandboxDisabled"))
        self.cache.fetch_archives.side_effect = fallback
        with self.assertRaisesRegex(Rejected, "aptSandboxDisabled") as error:
            self.backend.perform(self.manifest)
        self.assertEqual("EffectNotStarted", type(error.exception).__name__)
        self.assertEqual("fetch", error.exception.stage)
        self.assertEqual(["revalidate", "fetch"], self.calls)
        self.cache.commit.assert_not_called()

    def test_wrong_kind_and_targets_cannot_invoke_backend(self):
        for changes in ({"kind": "aptRefresh"}, {"targets": ["curl"]}):
            with self.subTest(changes=changes), self.assertRaises(Rejected):
                self.backend.perform(self.manifest | changes)
        self.assertEqual([], self.calls)


class UbuntuConfigurationTests(unittest.TestCase):
    def test_repeated_backend_construction_starts_with_a_fresh_effective_configuration(self):
        policy = policy_fixture()
        hooks = {key: ["reviewed-hook"] for key in HOOK_KEYS}
        policy["aptHooksSha256"] = digest(hooks)
        state = {}

        def clear(key):
            for existing in list(state):
                if existing == key or existing.startswith(key + "::"):
                    state.pop(existing)

        def initialize():
            # Actual libapt appends list-valued config on repeated init_config.
            state.setdefault("APT::NeverAutoRemove", []).append("kernel-pattern")
            state.update(deepcopy(hooks))

        config = SimpleNamespace(clear=clear, keys=lambda: list(state), set=state.__setitem__, value_list=lambda key: state.get(key, []),
                                 find=lambda key: state.get(key, ""))
        apt, pkg = ModuleType("apt"), ModuleType("apt_pkg")
        pkg.config, pkg.init_config, pkg.init_system = config, initialize, lambda: None
        with patch.dict(sys.modules, {"apt": apt, "apt_pkg": pkg}), \
             patch("ubuntu_backend.validate_policy", return_value=policy), patch("ubuntu_backend.verify_platform"), \
             patch("ubuntu_backend.read_apt_hooks", return_value=hooks):
            UbuntuBackend(object(), policy_override=policy)
            first = deepcopy(state)
            UbuntuBackend(object(), policy_override=policy)
            self.assertEqual(first, state)

    def test_private_configuration_suppresses_only_reviewed_hook_values(self):
        policy = policy_fixture()
        hooks = {key: ["reviewed-hook"] for key in HOOK_KEYS}
        policy["aptHooksSha256"] = digest(hooks)
        state = dict(hooks)
        config = SimpleNamespace(clear=lambda key: state.pop(key, None), keys=lambda: list(state), set=state.__setitem__,
                                 value_list=lambda key: state.get(key, []), find=lambda key: state.get(key, ""))
        apt, pkg = ModuleType("apt"), ModuleType("apt_pkg")
        pkg.config, pkg.init_config, pkg.init_system = config, lambda: None, lambda: None
        with patch.dict(sys.modules, {"apt": apt, "apt_pkg": pkg}), \
             patch("ubuntu_backend.validate_policy", return_value=policy), patch("ubuntu_backend.verify_platform"), \
             patch("ubuntu_backend.read_apt_hooks", return_value=hooks):
            for _ in range(2):
                UbuntuBackend(object(), policy_override=policy)
                self.assertTrue(all(key not in state for key in HOOK_KEYS))
                self.assertEqual("", state["Dir::Cache::pkgcache"])
                self.assertEqual("", state["Dir::Cache::srcpkgcache"])
                self.assertIn("ubuntu-noble-distro-info-data", state["Dir::State::lists"])
                self.assertEqual("/usr/bin/dpkg", state["Dir::Bin::dpkg"])
            with patch("ubuntu_backend.read_apt_hooks", return_value={key: [] for key in HOOK_KEYS}), \
                 self.assertRaisesRegex(Rejected, "aptHooksChanged"):
                UbuntuBackend(object(), policy_override=policy)

    def test_config_drift_is_bound_and_dpkg_hooks_or_redirects_are_rejected(self):
        backend = UbuntuBackend.__new__(UbuntuBackend)
        dump = Mock(return_value="effective-options")
        backend.pkg = SimpleNamespace(config=SimpleNamespace(dump=dump, find=lambda _: "_apt"))
        with patch("ubuntu_backend.root_path"), patch.object(Path, "iterdir", return_value=[]), \
             patch("ubuntu_backend.archive_cache_state", return_value={"uid": 42, "gid": 0, "mode": 0o700}), \
             patch("ubuntu_backend.file_hash", return_value="a" * 64), \
             patch("ubuntu_backend.safe_bytes", return_value=b"# stock\nno-debsig\nlog /var/log/dpkg.log\n") as read:
            before = backend.configuration()
            dump.return_value = "changed-options"
            self.assertNotEqual(before, backend.configuration())
            for option in (b"pre-invoke=/bin/sh", b"root=/tmp/elsewhere", b"force-depends", b"path-exclude=/usr/*"):
                read.return_value = option
                with self.subTest(option=option), self.assertRaisesRegex(Rejected, "unqualifiedDpkgConfiguration"):
                    backend.configuration()


class UbuntuServiceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.backend = UbuntuBackend.__new__(UbuntuBackend)
        self.backend.host = SimpleNamespace(unit=lambda: {"invocationId": "b" * 32}, boot="same-boot")
        self.backend.auto_marks = lambda _: {PACKAGE + ":all": False}
        self.unit = "sshbay-test-sshd.service"
        self.properties = {"Id": self.unit, "LoadState": "loaded", "ActiveState": "active", "SubState": "running",
                           "InvocationID": "a" * 32, "MainPID": "123", "NeedDaemonReload": "no",
                           "FragmentPath": "/etc/systemd/system/" + self.unit, "DropInPaths": ""}
        self.commands = []

        def run(arguments, **kwargs):
            self.commands.append(arguments)
            if arguments[0] == "/usr/bin/dpkg-query":
                return PACKAGE + "\t1.0\tall\tii \n"
            if arguments[2] == "ssh.service":
                return "Id=ssh.service\nLoadState=masked\nActiveState=inactive\n"
            return "\n".join(key + "=" + value for key, value in self.properties.items())

        self.stack.enter_context(patch("ubuntu_backend.run", side_effect=run))
        self.files = self.stack.enter_context(patch("ubuntu_backend.file_hash", return_value="c" * 64))

    def test_exact_provisioned_test_service_is_used_while_regular_ssh_stays_masked(self):
        snapshot = self.backend.snapshot(object())
        self.assertEqual(self.unit, snapshot["services"]["ssh"]["properties"]["Id"])
        self.assertEqual(self.unit, self.commands[1][2])
        self.assertEqual({"/etc/systemd/system/" + self.unit, "/etc/ssh/sshbay-test-sshd_config"},
                         {call.args[0].as_posix() for call in self.files.call_args_list})
        self.files.return_value = "d" * 64
        self.assertNotEqual(digest(snapshot["services"]), digest(self.backend.snapshot(object())["services"]))

    def test_wrong_fragment_dropins_or_service_identity_fail_closed(self):
        for key, value in (("Id", "ssh.service"), ("FragmentPath", "/usr/lib/systemd/system/ssh.service"),
                           ("DropInPaths", "/etc/systemd/system/test.conf"), ("MainPID", "0"),
                           ("ActiveState", "inactive"), ("NeedDaemonReload", "yes")):
            old = self.properties[key]
            self.properties[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(Rejected, "serviceIdentityUnavailable"):
                self.backend.snapshot(object())
            self.properties[key] = old


class UbuntuBaselineTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.policy = policy_fixture()
        self.policy["aptHooksSha256"] = digest({})
        self.backend = UbuntuBackend.__new__(UbuntuBackend)
        self.backend.policy, self.backend.override = self.policy, False
        self.backend.eligible_package = lambda _: None
        self.snapshot = {"inventory": {PACKAGE: [self.policy["installedVersion"], "all", "ii "]},
                         "autoMarks": {PACKAGE: False}, "services": {"ssh": "same"}}
        self.backend.snapshot = lambda _: self.snapshot
        self.backend.auto_marks = lambda _: self.snapshot["autoMarks"]
        self.backend.resolve = lambda _: [{"name": PACKAGE, "installedVersion": self.policy["installedVersion"],
            "candidateVersion": self.policy["candidateVersion"], "held": False, "effect": "upgrade"}]
        self.backend.configuration = lambda: "1" * 64
        self.backend.index_state = lambda: [{"sha256": "2" * 64}]
        self.controls = self.stack.enter_context(patch("ubuntu_backend.installed_controls", return_value=self.policy["installedControls"]))
        self.triggers = self.stack.enter_context(patch("ubuntu_backend.trigger_state", return_value="3" * 64))
        self.load = self.stack.enter_context(patch("ubuntu_backend.load_policy", return_value=self.policy))
        self.hooks = self.stack.enter_context(patch("ubuntu_backend.read_apt_hooks", return_value={}))
        self.files = self.stack.enter_context(patch("ubuntu_backend.file_hash", return_value="4" * 64))
        self.paths = self.stack.enter_context(patch("ubuntu_backend.installed_paths", return_value=list(self.policy["payload"])))
        self.audit = self.stack.enter_context(patch("ubuntu_backend.run", return_value=""))
        self.artifacts = self.stack.enter_context(patch("ubuntu_backend.verify_artifacts"))
        self.stack.enter_context(patch("ubuntu_backend.root_path"))

    def test_baseline_binds_all_twelve_digests_and_suppresses_archive_url(self):
        baseline = self.backend.baseline(object())
        self.assertEqual(PROFILE, baseline["profile"])
        self.assertEqual(12, len([key for key in baseline if key.endswith("Sha256")]))
        self.assertNotIn("archiveUrl", baseline["provenance"])
        self.assertEqual(digest(self.policy), baseline["policySha256"])
        self.assertEqual(digest(self.snapshot["inventory"]), baseline["inventorySha256"])

    def test_policy_hook_control_artifact_trigger_and_audit_drift_fail_closed(self):
        cases = [(self.load, self.policy | {"expiresAt": "changed"}), (self.hooks, {"other": []}),
                 (self.controls, {"distro-info-data.list": "changed"}), (self.audit, "dpkg is broken")]
        for boundary, value in cases:
            old = boundary.return_value
            boundary.return_value = value
            with self.subTest(value=value), self.assertRaises(Rejected):
                self.backend.baseline(object())
            boundary.return_value = old
        for boundary in (self.artifacts, self.triggers):
            boundary.side_effect = Rejected("changed")
            with self.assertRaises(Rejected):
                self.backend.baseline(object())
            boundary.side_effect = None

    def test_post_payload_and_control_hashes_and_audit_are_verified(self):
        self.backend.before = self.snapshot
        self.backend.applied_baseline = {"triggersSha256": "3" * 64, "aptConfigSha256": "1" * 64}
        self.backend.old_paths = list(self.policy["payload"])
        self.snapshot = {**self.snapshot, "inventory": {PACKAGE: [self.policy["candidateVersion"], "all", "ii "]}}
        self.controls.return_value = {PACKAGE + ".list": "a" * 64,
                                      PACKAGE + ".md5sums": self.policy["controls"]["md5sums"]}
        self.files.side_effect = lambda path: self.policy["payload"][path.as_posix()]
        self.backend.verify_post(object())
        self.files.side_effect = None
        self.files.return_value = "0" * 64
        with self.assertRaisesRegex(Rejected, "verificationFailed"):
            self.backend.verify_post(object())
        self.files.side_effect = lambda path: self.policy["payload"][path.as_posix()]
        self.controls.return_value[PACKAGE + ".md5sums"] = "0" * 64
        with self.assertRaisesRegex(Rejected, "verificationFailed"):
            self.backend.verify_post(object())
        self.controls.return_value[PACKAGE + ".md5sums"] = self.policy["controls"]["md5sums"]
        self.audit.return_value = "pending triggers"
        with self.assertRaisesRegex(Rejected, "verificationFailed"):
            self.backend.verify_post(object())
        self.audit.return_value = ""
        self.triggers.return_value = "9" * 64
        with self.assertRaisesRegex(Rejected, "triggerStateChanged"):
            self.backend.verify_post(object())
        self.triggers.return_value = "3" * 64
        self.backend.configuration = lambda: "9" * 64
        with self.assertRaisesRegex(Rejected, "aptConfigurationChanged"):
            self.backend.verify_post(object())

    def test_multiarch_auto_marks_cannot_overwrite_each_other(self):
        packages = [SimpleNamespace(name="libexample", installed=SimpleNamespace(architecture=architecture),
                                    is_auto_installed=automatic)
                    for architecture, automatic in (("amd64", False), ("i386", True))]
        self.assertEqual({"libexample:amd64": False, "libexample:i386": True},
                         UbuntuBackend.auto_marks(self.backend, packages))


if __name__ == "__main__":
    unittest.main()
