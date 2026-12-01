"""Live Ubuntu APT refresh and version-bound package upgrades under production policy."""

from contextlib import contextmanager
import hashlib
from pathlib import Path

from contract import DefiniteFailure, EffectNotStarted, Rejected, require
from linux_host import file_hash, root_path, run
from production_policy import validate_production_transaction

MAX_SOURCES_FILES = 64
MAX_DPKG_STATUS = 32 * 1024 * 1024


class ProductionAptBackend:
    def __init__(self, host):
        import apt
        import apt_pkg
        self.apt, self.pkg, self.host = apt, apt_pkg, host
        self.apt_policy = host.policy["apt"]

    def _open_readonly_cache(self):
        self.pkg.init_config()
        self.pkg.config.set("Dir::Cache::pkgcache", "")
        self.pkg.config.set("Dir::Cache::srcpkgcache", "")
        self.pkg.init_system()
        return self.apt.Cache()

    @contextmanager
    def locks(self):
        root_path(Path("/var/lib/apt/lists"), True)
        lock_path = Path("/var/lib/apt/lists/lock")
        if lock_path.exists() or lock_path.is_symlink():
            root_path(lock_path)
        try:
            with self.pkg.SystemLock(), self.pkg.FileLock(str(lock_path)):
                yield
        except (SystemError, OSError) as error:
            raise EffectNotStarted("packageManagerBusy", "locks") from error

    def sources_hash(self) -> str:
        digest = hashlib.sha256()
        main_list = Path("/etc/apt/sources.list")
        if main_list.exists() or main_list.is_symlink():
            digest.update(b"sources.list\0")
            digest.update(file_hash(main_list).encode("ascii"))
        parts_dir = Path("/etc/apt/sources.list.d")
        if parts_dir.exists() or parts_dir.is_symlink():
            root_path(parts_dir, True)
            entries = sorted(parts_dir.iterdir(), key=lambda p: p.name)
            require(len(entries) <= MAX_SOURCES_FILES, "aptConfigurationChanged")
            for entry in entries:
                if entry.name.endswith((".list", ".sources")):
                    digest.update(entry.name.encode("utf-8"))
                    digest.update(b"\0")
                    digest.update(file_hash(entry).encode("ascii"))
        return digest.hexdigest()

    def holds(self, cache) -> list[str]:
        return sorted(pkg.name for pkg in cache if pkg._pkg.selected_state == self.pkg.SELSTATE_HOLD)

    def require_clean_dpkg(self) -> None:
        audit = run(["/usr/bin/dpkg", "--audit"], timeout=15).strip()
        require(audit == "", "packageStateInvalid")

    def inspect_refresh(self) -> dict:
        require(self.apt_policy["allowRefresh"] is True, "unqualifiedTransaction")
        with self.locks():
            self.require_clean_dpkg()
            cache = self._open_readonly_cache()
            return {
                "aptSourcesSha256": self.sources_hash(),
                "dpkgStatusSha256": file_hash(Path("/var/lib/dpkg/status"), MAX_DPKG_STATUS),
                "holds": self.holds(cache),
            }

    def inspect_packages(self, targets: list[str]) -> dict:
        require(self.apt_policy["allowPackageUpdate"] is True, "unqualifiedTransaction")
        require(1 <= len(targets) <= self.apt_policy["maxPackagesPerOperation"], "unqualifiedTransaction")
        with self.locks():
            self.require_clean_dpkg()
            cache = self._open_readonly_cache()
            holds = self.holds(cache)
            held_set = set(holds)
            for name in targets:
                require(name in cache, "packageUnavailable")
                pkg = cache[name]
                require(pkg.installed is not None and pkg.candidate is not None, "packageUnavailable")
                require(pkg._pkg.current_state == self.pkg.CURSTATE_INSTALLED, "packageStateInvalid")
                require(name not in held_set and pkg._pkg.selected_state != self.pkg.SELSTATE_HOLD, "heldPackage")
                require(pkg.is_upgradable and pkg.installed.version != pkg.candidate.version, "noEligibleUpdate")
            for name in targets:
                cache[name].mark_upgrade()
            require(cache.broken_count == 0, "unqualifiedTransaction")
            rows = []
            for changed in cache.get_changes():
                if changed.marked_delete:
                    raise Rejected("unqualifiedTransaction")
                if changed.marked_downgrade:
                    raise Rejected("unqualifiedTransaction")
                if changed._pkg.selected_state == self.pkg.SELSTATE_HOLD or changed.name in held_set:
                    raise Rejected("heldPackage")
                effect = "upgrade" if changed.marked_upgrade else ("add" if changed.marked_install else "unsupported")
                rows.append({
                    "name": changed.name,
                    "installedVersion": changed.installed.version if changed.installed else None,
                    "candidateVersion": changed.candidate.version if changed.candidate else None,
                    "held": False,
                    "effect": effect,
                })
            validated = validate_production_transaction(rows, targets, self.apt_policy)
            return {
                "aptSourcesSha256": self.sources_hash(),
                "dpkgStatusSha256": file_hash(Path("/var/lib/dpkg/status"), MAX_DPKG_STATUS),
                "holds": holds,
                "packages": validated,
            }

    def perform_refresh(self, manifest: dict) -> None:
        try:
            current = self.inspect_refresh()
        except EffectNotStarted:
            raise
        except Rejected as error:
            raise EffectNotStarted(error.code, "preconditions") from error
        if current != manifest["baseline"]:
            raise EffectNotStarted("evidenceChanged", "preconditions")
        try:
            run(["/usr/bin/apt-get", "-q", "update"], timeout=120, output_limit=512 * 1024)
        except Rejected as error:
            try:
                self.require_clean_dpkg()
                raise DefiniteFailure(error.code, "execution") from error
            except DefiniteFailure:
                raise
            except Rejected:
                pass
            raise
        self.require_clean_dpkg()
        cache = self._open_readonly_cache()
        require(self.holds(cache) == manifest["baseline"]["holds"], "verificationFailed")
        require(self.sources_hash() == manifest["baseline"]["aptSourcesSha256"], "verificationFailed")

    def perform_packages(self, manifest: dict) -> None:
        targets = manifest["targets"]
        try:
            current = self.inspect_packages(targets)
        except EffectNotStarted:
            raise
        except Rejected as error:
            raise EffectNotStarted(error.code, "preconditions") from error
        if current != manifest["baseline"]:
            raise EffectNotStarted("evidenceChanged", "preconditions")
        rows = manifest["baseline"]["packages"]
        pre_cache = self._open_readonly_cache()
        auto_upgrades = [
            row["name"]
            for row in rows
            if row["effect"] == "upgrade"
            and row["name"] in pre_cache
            and bool(getattr(pre_cache[row["name"]], "is_auto_installed", False))
        ]
        specs = [f"{row['name']}={row['candidateVersion']}" for row in rows]
        command = [
            "/usr/bin/apt-get", "-y", "-q", "--no-remove", "--no-allow-downgrades",
            "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
            "install", "--", *specs,
        ]
        try:
            run(command, timeout=240, output_limit=1024 * 1024)
            auto_restore = sorted({row["name"] for row in rows if row["effect"] == "add"} | set(auto_upgrades))
            if auto_restore:
                run(["/usr/bin/apt-mark", "auto", "--", *auto_restore], timeout=30, output_limit=65536)
            self.require_clean_dpkg()
            cache = self._open_readonly_cache()
            require(self.holds(cache) == manifest["baseline"]["holds"], "verificationFailed")
            for row in rows:
                require(row["name"] in cache, "verificationFailed")
                pkg = cache[row["name"]]
                require(pkg.installed is not None and pkg.installed.version == row["candidateVersion"],
                        "verificationFailed")
                require(pkg._pkg.current_state == self.pkg.CURSTATE_INSTALLED, "verificationFailed")
        except Rejected as error:
            try:
                self.require_clean_dpkg()
                raise DefiniteFailure(error.code, "execution") from error
            except DefiniteFailure:
                raise
            except Rejected:
                pass
            raise
