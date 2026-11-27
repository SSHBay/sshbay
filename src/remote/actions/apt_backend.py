"""Only a pinned, data-only local qualification package may be changed."""

from contextlib import contextmanager
from pathlib import Path
import os
import stat
from urllib.parse import unquote, urlsplit

from contract import PACKAGE, ROOT, SOURCE_LIST, Rejected, require
from linux_host import file_hash, root_path, run, safe_bytes


def validate_transaction(rows: list[dict]) -> None:
    require(len(rows) == 1, "unqualifiedTransaction")
    row = rows[0]
    require(set(row) == {"name", "installedVersion", "candidateVersion", "held", "effect"},
            "unqualifiedTransaction")
    require(row == {"name": PACKAGE, "installedVersion": "1.0", "candidateVersion": "2.0",
                    "held": False, "effect": "upgrade"}, "unqualifiedTransaction")


class AptBackend:
    def __init__(self, host):
        import apt
        import apt_pkg
        self.apt, self.pkg, self.host = apt, apt_pkg, host
        apt_pkg.init_config()
        # Process-local configuration: only the root-pinned offline source and no hooks.
        # No configuration files, timers, existing holds or system policy are rewritten.
        for key in ("DPkg::Pre-Invoke", "DPkg::Post-Invoke", "DPkg::Pre-Install-Pkgs",
                    "APT::Update::Pre-Invoke", "APT::Update::Post-Invoke", "APT::Update::Post-Invoke-Success"):
            apt_pkg.config.clear(key)
        apt_pkg.config.set("Dir::Etc::sourcelist", SOURCE_LIST)
        apt_pkg.config.set("Dir::Etc::sourceparts", "-")
        apt_pkg.config.set("Acquire::Retries", "0")
        apt_pkg.config.set("Acquire::Languages", "none")
        apt_pkg.config.set("APT::Get::List-Cleanup", "false")
        apt_pkg.config.set("Dpkg::Use-Pty", "0")
        # Root inspection must not create or refresh apt's binary cache files.
        # memonly=True alone disables pkgcache but leaves srcpkgcache writable.
        apt_pkg.config.set("Dir::Cache::pkgcache", "")
        apt_pkg.config.set("Dir::Cache::srcpkgcache", "")
        apt_pkg.init_system()

    @contextmanager
    def locks(self):
        # apt commit nests SystemLock and releases/reacquires only its inner dpkg lock.
        # Never combine a raw dpkg lock with a second apt-get process.
        root_path(Path("/var/lib/apt/lists"), True)
        lock_path = Path("/var/lib/apt/lists/lock")
        if lock_path.exists() or lock_path.is_symlink():
            root_path(lock_path)
        try:
            with self.pkg.SystemLock(), self.pkg.FileLock(str(lock_path)):
                yield
        except (SystemError, OSError) as error:
            raise Rejected("packageManagerBusy") from error

    def repository(self):
        expected = "deb [trusted=yes] file:" + ROOT + "/repository ./\n"
        require(safe_bytes(Path(SOURCE_LIST), 1024).decode() == expected, "repositoryPolicyChanged")
        repository = Path(ROOT) / "repository"
        root_path(repository, True)
        require(set(self.host.policy["archives"]) == {"1.0", "2.0"}, "invalidPolicy")
        hashes = {}
        for version in ("1.0", "2.0"):
            path = repository / f"{PACKAGE}_{version}_all.deb"
            expected_hash = self.host.policy["archives"][version]
            require(file_hash(path) == expected_hash, "archivePolicyChanged")
            hashes[version] = expected_hash
        # The repository index itself is root-owned and bound in every manifest.
        return {"archives": hashes, "packagesSha256": file_hash(repository / "Packages"),
                "sourceSha256": file_hash(Path(SOURCE_LIST))}

    def index_state(self, repository_sha256):
        directory = Path("/var/lib/apt/lists")
        root_path(directory, True)
        paths = sorted(directory.glob("*sshbay-actions*"))
        require(len(paths) <= 8, "invalidIndexState")
        result = []
        for path in paths:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                # APT links this exact file-repository index instead of copying it.
                # Never follow arbitrary list links or relax root_path globally.
                target = ROOT + "/repository/Packages"
                require(path.name == "_var_lib_sshbay-actions_repository_._Packages"
                        and info.st_uid == 0, "unsafeIndexLink")
                link_target = os.readlink(path)
                require(link_target in (target, ROOT + "/repository/./Packages"), "unsafeIndexLink")
                sha256 = file_hash(Path(target))
                require(sha256 == repository_sha256, "repositoryPolicyChanged")
                observed = path.lstat()
                require(all(getattr(info, key) == getattr(observed, key) for key in
                            ("st_mode", "st_uid", "st_dev", "st_ino", "st_mtime_ns", "st_ctime_ns"))
                        and os.readlink(path) == link_target, "evidenceChanged")
                result.append({"name": path.name, "sha256": sha256,
                               "mtimeNs": Path(target).stat().st_mtime_ns,
                               "link": {"target": link_target, "device": info.st_dev, "inode": info.st_ino,
                                        "mtimeNs": info.st_mtime_ns, "ctimeNs": info.st_ctime_ns}})
            else:
                require(stat.S_ISREG(info.st_mode), "invalidIndexState")
                result.append({"name": path.name, "sha256": file_hash(path), "mtimeNs": info.st_mtime_ns})
        return result

    def resolve(self, cache):
        require(PACKAGE in cache, "packageUnavailable")
        package = cache[PACKAGE]
        require(package.installed is not None and package.candidate is not None, "packageUnavailable")
        require(package._pkg.current_state == self.pkg.CURSTATE_INSTALLED, "packageStateInvalid")
        held = package._pkg.selected_state == self.pkg.SELSTATE_HOLD
        require(not held, "heldPackage")
        require(package.installed.version == "1.0" and package.candidate.version == "2.0", "noEligibleUpdate")
        candidate = package.candidate
        require(not candidate.record.get("Depends", "") and not candidate.record.get("Pre-Depends", "")
                and not candidate.record.get("Conflicts", "") and not candidate.record.get("Replaces", ""),
                "unqualifiedTransaction")
        archive = Path(ROOT) / "repository" / f"{PACKAGE}_2.0_all.deb"
        uri = urlsplit(candidate.uri)
        require(uri.scheme == "file" and uri.netloc == "" and Path(unquote(uri.path)) == archive,
                "unqualifiedOrigin")
        require(candidate.record.get("SHA256") == self.host.policy["archives"]["2.0"], "archivePolicyChanged")
        for suffix in ("preinst", "postinst", "prerm", "postrm", "triggers", "conffiles"):
            path = Path("/var/lib/dpkg/info") / (PACKAGE + "." + suffix)
            require(not path.exists() and not path.is_symlink(), "unqualifiedPackageScripts")
        package.mark_install(auto_fix=False, auto_inst=False, from_user=False)
        require(cache.broken_count == 0, "unqualifiedTransaction")
        rows = []
        for changed in cache.get_changes():
            rows.append({"name": changed.name,
                         "installedVersion": changed.installed.version if changed.installed else None,
                         "candidateVersion": changed.candidate.version if changed.candidate else None,
                         "held": changed._pkg.selected_state == self.pkg.SELSTATE_HOLD,
                         "effect": "upgrade" if changed.marked_upgrade and not changed.marked_delete else "unsupported"})
        validate_transaction(rows)
        return rows

    def baseline(self, kind, cache):
        repository = self.repository()
        require(run(["/usr/bin/dpkg", "--audit"], timeout=10).strip() == "", "packageStateInvalid")
        baseline = {"repository": repository, "indexes": self.index_state(repository["packagesSha256"]),
                    "dpkgStatusSha256": file_hash(Path("/var/lib/dpkg/status"), 16777216)}
        if kind == "packageUpdate":
            baseline["packages"] = self.resolve(cache)
        return baseline

    def inspect(self, kind):
        with self.locks():
            return self.baseline(kind, self.apt.Cache())

    def perform(self, manifest):
        from apt.progress.base import AcquireProgress, InstallProgress
        with self.locks():
            cache = self.apt.Cache()
            require(self.baseline(manifest["kind"], cache) == manifest["baseline"], "evidenceChanged")
            if manifest["kind"] == "aptRefresh":
                # update() itself obtains its lists lock. Do not nest raw list locks.
                pass
            else:
                require(cache.commit(AcquireProgress(), InstallProgress()), "packageOutcomeUnknown")
                cache.open()
                require(cache[PACKAGE].installed is not None and cache[PACKAGE].installed.version == "2.0",
                        "verificationFailed")
                require(safe_bytes(Path("/usr/share/sshbay-qualification/version"), 32) == b"2.0\n",
                        "verificationFailed")
                require(run(["/usr/bin/dpkg", "--audit"], timeout=10).strip() == "", "verificationFailed")
                return
        # Own helper lock remains held across this method. APT owns the lists lock
        # during update; exact source/repository hashes are checked on both sides.
        require(self.repository() == manifest["baseline"]["repository"], "evidenceChanged")
        require(cache.update(AcquireProgress(), sources_list=SOURCE_LIST), "packageOutcomeUnknown")
        cache.open()
        require(self.repository() == manifest["baseline"]["repository"] and PACKAGE in cache
                and cache[PACKAGE].candidate is not None and cache[PACKAGE].candidate.version == "2.0",
                "verificationFailed")
