"""Offline execution of the separately authenticated Ubuntu data package."""

from contextlib import contextmanager
from pathlib import Path
import os
import stat
from urllib.parse import unquote, urlsplit

from contract import ActionFailure, EffectNotStarted, Rejected, digest, require
from linux_host import file_hash, root_path, run, safe_bytes
from ubuntu_policy import (ARCHIVE_PATH, HOOK_KEYS, LISTS_DIR, PACKAGE, PROFILE, ROOT_DIR, SOURCE_PATH, STRUCTURAL_PATHS,
                           archive_cache_state, installed_controls, installed_paths, load_policy, read_apt_hooks,
                           trigger_state, validate_policy, verify_artifacts, verify_platform)

SSH_SERVICE = "sshbay-test-sshd.service"
SSH_UNIT_PATH = Path("/etc/systemd/system") / SSH_SERVICE
SSH_CONFIG_PATH = Path("/etc/ssh/sshbay-test-sshd_config")


def validate_transaction(rows: list[dict], policy: dict) -> None:
    expected = {"name": PACKAGE, "installedVersion": policy["installedVersion"],
                "candidateVersion": policy["candidateVersion"], "held": False, "effect": "upgrade"}
    require(rows == [expected], "unqualifiedTransaction")


def verify_transition(before: dict, after: dict, policy: dict) -> None:
    inventory = dict(before["inventory"])
    require(PACKAGE in inventory and inventory[PACKAGE] == [policy["installedVersion"], "all", "ii "],
            "verificationFailed")
    inventory[PACKAGE] = [policy["candidateVersion"], "all", "ii "]
    require(after == {**before, "inventory": inventory}, "verificationFailed")


class UbuntuBackend:
    def __init__(self, host, policy_override: dict | None = None):
        import apt
        import apt_pkg
        self.apt, self.pkg, self.host = apt, apt_pkg, host
        self.override = policy_override is not None
        self.policy = validate_policy(policy_override) if self.override else load_policy()
        verify_platform()
        require(digest(read_apt_hooks()) == self.policy["aptHooksSha256"], "aptHooksChanged")
        # libapt appends list entries on repeated init_config. Clear each root
        # subtree first; clear("") does not reset libapt's configuration tree.
        # This only resets this interpreter, including prior profile overrides.
        for key in sorted({key.split("::", 1)[0] for key in apt_pkg.config.keys() if key}):
            apt_pkg.config.clear(key)
        apt_pkg.init_config()
        require(not apt_pkg.config.value_list("DPkg::Options")
                and not apt_pkg.config.find("RootDir"), "unqualifiedAptConfiguration")
        # Qualified exception: reviewed host hooks are suppressed only in this
        # process for this script-free, trigger-free data package. No global edits.
        for key in HOOK_KEYS:
            apt_pkg.config.clear(key)
        settings = {"Dir": "/", "Dir::State": "/var/lib/apt", "Dir::State::status": "/var/lib/dpkg/status",
                    "Dir::Etc::sourcelist": str(SOURCE_PATH), "Dir::Etc::sourceparts": "-",
                    "Dir::State::lists": str(LISTS_DIR), "Dir::Bin::dpkg": "/usr/bin/dpkg",
                    "Dir::Cache::archives": str(ROOT_DIR / "cache" / "archives"),
                    "Dir::Cache::pkgcache": "", "Dir::Cache::srcpkgcache": "",
                    "Acquire::Retries": "0", "Acquire::Languages": "none", "APT::Get::List-Cleanup": "false",
                    "APT::Sandbox::User": "_apt",
                    "Dpkg::Use-Pty": "0", "APT::Install-Recommends": "false", "APT::Install-Suggests": "false"}
        for key, value in settings.items():
            apt_pkg.config.set(key, value)
        apt_pkg.init_system()

    @contextmanager
    def locks(self):
        root_path(LISTS_DIR, True)
        lock = LISTS_DIR / "lock"
        if lock.exists() or lock.is_symlink():
            root_path(lock)
        try:
            with self.pkg.SystemLock(), self.pkg.FileLock(str(lock)):
                yield
        except (SystemError, OSError) as error:
            raise Rejected("packageManagerBusy") from error

    def index_state(self) -> list[dict]:
        root_path(LISTS_DIR, True)
        name = (ROOT_DIR / "repository").as_posix().replace("/", "_") + "_._Packages"
        entries = list(LISTS_DIR.iterdir())
        require(len(entries) <= 4 and {p.name for p in entries} <= {name, "lock", "partial", "auxfiles"}
                and name in {p.name for p in entries}, "invalidIndexState")
        path, target = LISTS_DIR / name, ROOT_DIR / "repository" / "Packages"
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            link = os.readlink(path)
            require(info.st_uid == 0 and link in (str(target), str(ROOT_DIR) + "/repository/./Packages"),
                    "unsafeIndexLink")
            checksum = file_hash(target)
            observed = path.lstat()
            require(all(getattr(info, key) == getattr(observed, key) for key in
                        ("st_mode", "st_uid", "st_dev", "st_ino", "st_mtime_ns", "st_ctime_ns"))
                    and os.readlink(path) == link, "evidenceChanged")
            row = {"name": name, "sha256": checksum, "link": link, "device": info.st_dev,
                   "inode": info.st_ino, "mtimeNs": info.st_mtime_ns, "ctimeNs": info.st_ctime_ns}
        else:
            row = {"name": name, "sha256": file_hash(path), "mtimeNs": info.st_mtime_ns}
        require(row["sha256"] == self.policy["repositorySha256"], "repositoryPolicyChanged")
        return [row]

    def configuration(self) -> str:
        # Bind dpkg's separately read configuration as well as effective libapt
        # values. Dump remains in memory; only its digest leaves this boundary.
        require(self.pkg.config.find("APT::Sandbox::User") == "_apt", "aptSandboxDisabled")
        archive_cache = archive_cache_state()
        directory = Path("/etc/dpkg/dpkg.cfg.d")
        root_path(directory, True)
        paths = [Path("/etc/dpkg/dpkg.cfg"), *sorted(directory.iterdir())]
        require(len(paths) <= 32, "unqualifiedDpkgConfiguration")
        hashes = {}
        for path in paths:
            data = safe_bytes(path, 65536).decode("utf-8")
            options = [line.strip() for line in data.splitlines() if line.strip() and not line.lstrip().startswith("#")]
            require(all(option in ("no-debsig", "log /var/log/dpkg.log", "log=/var/log/dpkg.log", "force-unsafe-io")
                        for option in options), "unqualifiedDpkgConfiguration")
            hashes[str(path)] = file_hash(path)
        return digest({"apt": self.pkg.config.dump(), "dpkgFiles": hashes, "archiveCache": archive_cache})

    def eligible_package(self, cache):
        require(PACKAGE in cache, "packageUnavailable")
        package = cache[PACKAGE]
        require(package.installed is not None and package.candidate is not None, "packageUnavailable")
        require(package._pkg.current_state == self.pkg.CURSTATE_INSTALLED, "packageStateInvalid")
        require(package._pkg.selected_state != self.pkg.SELSTATE_HOLD, "heldPackage")
        require(package.installed.version == self.policy["installedVersion"]
                and package.candidate.version == self.policy["candidateVersion"]
                and self.pkg.version_compare(package.installed.version, package.candidate.version) < 0,
                "noEligibleUpdate")
        return package

    def resolve(self, cache) -> list[dict]:
        package = self.eligible_package(cache)
        for version in (package.installed, package.candidate):
            require(version.architecture == "all" and version.record.get("Essential", "no").lower() == "no"
                    and version.record.get("Protected", "no").lower() == "no"
                    and not any(version.record.get(field, "") for field in
                                ("Conffiles", "Triggers-Pending", "Triggers-Awaited")), "unqualifiedPackage")
        candidate = package.candidate
        require(not any(candidate.record.get(field, "") for field in
                        ("Depends", "Pre-Depends", "Conflicts", "Replaces"))
                and candidate.record.get("Breaks", "") in ("", "distro-info (<< 1.0~)"), "unqualifiedTransaction")
        uri = urlsplit(candidate.uri)
        require(uri.scheme == "file" and not uri.netloc and not uri.query and not uri.fragment
                and Path(unquote(uri.path)) == ARCHIVE_PATH, "unqualifiedOrigin")
        require(candidate.record.get("SHA256") == self.policy["archive"]["sha256"], "archivePolicyChanged")
        package.mark_install(auto_fix=False, auto_inst=False, from_user=False)
        require(cache.broken_count == 0, "unqualifiedTransaction")
        rows = [{"name": changed.name,
                 "installedVersion": changed.installed.version if changed.installed else None,
                 "candidateVersion": changed.candidate.version if changed.candidate else None,
                 "held": changed._pkg.selected_state == self.pkg.SELSTATE_HOLD,
                 "effect": "upgrade" if changed.marked_upgrade and not changed.marked_delete
                 and not changed.marked_downgrade else "unsupported"} for changed in cache.get_changes()]
        validate_transaction(rows, self.policy)
        return rows

    def auto_marks(self, cache) -> dict[str, bool]:
        return {package.name + ":" + package.installed.architecture: package.is_auto_installed
                for package in cache if package.installed is not None}

    def snapshot(self, cache) -> dict:
        output = run(["/usr/bin/dpkg-query", "--show",
                      "--showformat=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n"],
                     timeout=10, output_limit=524288)
        inventory = {}
        for line in output.splitlines():
            columns = line.split("\t")
            require(len(columns) == 4 and columns[0] not in inventory, "packageStateInvalid")
            inventory[columns[0]] = columns[1:]
        require(PACKAGE in inventory, "packageUnavailable")
        properties = "Id,LoadState,ActiveState,SubState,InvocationID,MainPID,FragmentPath,DropInPaths,NeedDaemonReload"
        ssh = run(["/usr/bin/systemctl", "show", SSH_SERVICE, "--no-pager", "--property=" + properties])
        values = dict(line.split("=", 1) for line in ssh.splitlines() if "=" in line)
        require(values.get("Id") == SSH_SERVICE and values.get("LoadState") == "loaded"
                and values.get("ActiveState") == "active" and values.get("SubState") == "running"
                and values.get("FragmentPath") == SSH_UNIT_PATH.as_posix() and values.get("DropInPaths") == ""
                and values.get("MainPID", "").isdecimal() and int(values["MainPID"]) > 1
                and values.get("NeedDaemonReload") == "no" and len(values.get("InvocationID", "")) == 32,
                "serviceIdentityUnavailable")
        identity = {"properties": values, "unitSha256": file_hash(SSH_UNIT_PATH),
                    "configSha256": file_hash(SSH_CONFIG_PATH)}
        return {"inventory": inventory, "autoMarks": self.auto_marks(cache),
                "services": {"qualification": self.host.unit(), "ssh": identity, "boot": self.host.boot}}

    def baseline(self, cache) -> dict:
        current = validate_policy(self.policy) if self.override else load_policy()
        require(current == self.policy, "evidenceChanged")
        verify_artifacts(self.policy)
        require(digest(read_apt_hooks()) == self.policy["aptHooksSha256"], "aptHooksChanged")
        # Report a consumed upgrade directly, before comparing now-obsolete
        # installed control files against the pre-upgrade preparation snapshot.
        self.eligible_package(cache)
        controls = installed_controls()
        require(controls == self.policy["installedControls"], "installedControlsChanged")
        paths = installed_paths()
        for path in paths:
            root_path(Path(path), directory=path in STRUCTURAL_PATHS)
        triggers = trigger_state(list(self.policy["payload"]) + paths)
        require(run(["/usr/bin/dpkg", "--audit"], timeout=10).strip() == "", "packageStateInvalid")
        require(run(["/usr/bin/dpkg", "--verify", PACKAGE], timeout=10).strip() == "", "installedPayloadChanged")
        self.before, self.old_paths = self.snapshot(cache), paths
        rows = self.resolve(cache)
        require(self.auto_marks(cache) == self.before["autoMarks"], "unqualifiedAutoMarks")
        return {"profile": PROFILE, "policySha256": digest(self.policy),
                "repositorySha256": self.policy["repositorySha256"], "archiveSha256": self.policy["archive"]["sha256"],
                "expiresAt": self.policy["expiresAt"],
                "provenance": {k: v for k, v in self.policy["provenance"].items() if k != "archiveUrl"},
                "packages": rows, "dpkgStatusSha256": file_hash(Path("/var/lib/dpkg/status"), 16777216),
                "controlsSha256": digest({"installed": controls, "candidate": self.policy["controls"]}),
                "triggersSha256": triggers, "aptHooksSha256": self.policy["aptHooksSha256"],
                "aptConfigSha256": self.configuration(), "indexesSha256": digest({"indexes": self.index_state(),
                                                                            "source": file_hash(SOURCE_PATH)}),
                "inventorySha256": digest(self.before["inventory"]), "autoMarksSha256": digest(self.before["autoMarks"]),
                "servicesSha256": digest(self.before["services"])}

    def inspect(self) -> dict:
        with self.locks():
            return self.baseline(self.apt.Cache())

    def verify_post(self, cache) -> None:
        self.stage = "postInventory"
        verify_transition(self.before, self.snapshot(cache), self.policy)
        self.stage = "postPayload"
        paths = installed_paths()
        expected = set(self.policy["payload"])
        observed = set(paths) - STRUCTURAL_PATHS
        require(observed == expected, "verificationFailed")
        for path, checksum in self.policy["payload"].items():
            require(file_hash(Path(path)) == checksum, "verificationFailed")
        for old in set(self.old_paths) - set(paths):
            require(not Path(old).exists() and not Path(old).is_symlink(), "verificationFailed")
        self.stage = "postControls"
        controls = installed_controls()  # New scripts/conffiles/triggers are forbidden too.
        require(controls[PACKAGE + ".md5sums"] == self.policy["controls"]["md5sums"], "verificationFailed")
        self.stage = "postTriggers"
        require(trigger_state(list(self.policy["payload"]) + self.old_paths) == self.applied_baseline["triggersSha256"],
                "triggerStateChanged")
        self.stage = "postConfiguration"
        require(self.configuration() == self.applied_baseline["aptConfigSha256"], "aptConfigurationChanged")
        self.stage = "postArtifacts"
        verify_artifacts(self.policy)
        self.stage = "postAudit"
        require(run(["/usr/bin/dpkg", "--audit"], timeout=10).strip() == "", "verificationFailed")
        require(run(["/usr/bin/dpkg", "--verify", PACKAGE], timeout=10).strip() == "", "verificationFailed")

    def perform(self, manifest: dict) -> None:
        from apt.progress.base import AcquireProgress, InstallProgress
        effect_possible = False
        self.stage = "locks"
        try:
            require(manifest["kind"] == "packageUpdate" and manifest["targets"] == [PACKAGE], "invalidRequest")
            with self.locks():
                cache = self.apt.Cache()
                self.stage = "resolve"
                self.applied_baseline = self.baseline(cache)
                require(self.applied_baseline == manifest["baseline"], "evidenceChanged")
                self.stage = "fetch"
                # This acquires only the already pinned local archive. Return is
                # undefined in python-apt; failure is signalled by exceptions.
                cache.fetch_archives(AcquireProgress(), allow_unauthenticated=False)
                require(self.configuration() == self.applied_baseline["aptConfigSha256"], "aptConfigurationChanged")
                self.stage = "commit"
                effect_possible = True
                require(cache.commit(AcquireProgress(), InstallProgress()), "packageOutcomeUnknown")
                cache.open()
                self.verify_post(cache)
        except Exception as error:
            code = error.code if isinstance(error, Rejected) else "unexpectedFailure"
            if not effect_possible:
                raise EffectNotStarted(code, self.stage) from error
            raise ActionFailure(code, self.stage) from error
