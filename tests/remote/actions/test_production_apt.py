from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))

from contract import FAILURE_CODES, Rejected
from journal import Journal
from production_apt import solve_package_upgrades
from service import ActionService


class _FakeRawPkg:
    def __init__(self, name, current_state=6, selected_state=1):
        self.name = name
        self.current_state = current_state
        self.selected_state = selected_state


class _FakeVer:
    def __init__(self, version):
        self.version = version


class _FakePkg:
    def __init__(
        self,
        name,
        installed="1.0-1",
        candidate="1.0-2",
        is_upgradable=True,
        held=False,
        is_auto_installed=False,
        marked_install=False,
        marked_downgrade=False,
    ):
        self.name = name
        self._pkg = _FakeRawPkg(name, current_state=6, selected_state=2 if held else 1)
        self.installed = _FakeVer(installed) if installed is not None else None
        self.candidate = _FakeVer(candidate) if candidate is not None else None
        self.is_upgradable = is_upgradable
        self.is_auto_installed = is_auto_installed
        self.marked_upgrade = False
        self.marked_install = marked_install
        self.marked_delete = False
        self.marked_downgrade = marked_downgrade
        self.raise_on_mark_upgrade = False

    def mark_upgrade(self):
        if self.raise_on_mark_upgrade:
            raise SystemError("mark_upgrade failed")
        self.marked_upgrade = True


class _FakeDepCache:
    def __init__(
        self,
        pkgs,
        *,
        coupled_pair=None,
        requires_removal=None,
        kept_back=None,
        phased=None,
        add_dep=None,
        downgrade_pkg=None,
        touch_held=None,
        fail_mark_install=False,
        fail_resolve=False,
        leave_broken=False,
    ):
        self._pkgs = pkgs
        self._coupled_pair = set(coupled_pair or ())
        self._requires_removal = dict(requires_removal or {})
        self._kept_back = set(kept_back or ())
        self._phased = set(phased or ())
        self._add_dep = dict(add_dep or {})
        self._downgrade_pkg = dict(downgrade_pkg or {})
        self._touch_held = dict(touch_held or {})
        self._fail_mark_install = fail_mark_install
        self._fail_resolve = fail_resolve
        self._leave_broken = leave_broken
        self.broken_count = 0
        self.protected = set()
        self.from_user_calls = {}

    def phasing_applied(self, raw_pkg):
        return raw_pkg.name in self._phased

    def mark_install(self, raw_pkg, auto_inst, from_user):
        if self._fail_mark_install:
            raise SystemError("depcache mark_install error")
        pkg = self._pkgs[raw_pkg.name]
        pkg.marked_upgrade = True
        self.from_user_calls[raw_pkg.name] = from_user
        if auto_inst:
            if self._coupled_pair and raw_pkg.name in self._coupled_pair:
                unmarked = [n for n in self._coupled_pair if not self._pkgs[n].marked_upgrade]
                if unmarked:
                    self.broken_count += 1
            if raw_pkg.name in self._requires_removal:
                self.broken_count += 1
            if raw_pkg.name in self._kept_back:
                self.broken_count += 1
            if raw_pkg.name in self._add_dep:
                self._pkgs[self._add_dep[raw_pkg.name]].marked_install = True
            if raw_pkg.name in self._downgrade_pkg:
                self._pkgs[self._downgrade_pkg[raw_pkg.name]].marked_downgrade = True
            if raw_pkg.name in self._touch_held:
                self._pkgs[self._touch_held[raw_pkg.name]].marked_upgrade = True
            if self._leave_broken:
                self.broken_count += 1


class _FakeProblemResolver:
    def __init__(self, depcache):
        self.depcache = depcache

    def clear(self, raw_pkg):
        self.depcache.protected.discard(raw_pkg.name)

    def protect(self, raw_pkg):
        self.depcache.protected.add(raw_pkg.name)

    def resolve(self, fix_broken=True):
        if self.depcache._fail_resolve:
            raise SystemError("resolver failed")
        if self.depcache._leave_broken:
            return False
        if self.depcache._coupled_pair and self.depcache._coupled_pair.issubset(self.depcache.protected):
            for name in self.depcache._coupled_pair:
                self.depcache._pkgs[name].marked_upgrade = True
            self.depcache.broken_count = 0
        for name, del_name in self.depcache._requires_removal.items():
            if self.depcache._pkgs[name].marked_upgrade:
                self.depcache._pkgs[del_name].marked_delete = True
                self.depcache.broken_count = 0
        for name in self.depcache._kept_back:
            if self.depcache._pkgs[name].marked_upgrade:
                self.depcache._pkgs[name].marked_upgrade = False
                self.depcache.broken_count = 0
        return True


class _FakeAptPkgMod:
    CURSTATE_INSTALLED = 6
    SELSTATE_HOLD = 2
    ProblemResolver = _FakeProblemResolver


class _FakeCache:
    def __init__(self, pkgs, aliases=None, **dep_opts):
        self._pkgs = {p.name: p for p in pkgs}
        self._aliases = dict(aliases or {})
        self._depcache = _FakeDepCache(self._pkgs, **dep_opts)

    def __contains__(self, name):
        return name in self._pkgs or name in self._aliases

    def __getitem__(self, name):
        if name in self._aliases:
            return self._pkgs[self._aliases[name]]
        return self._pkgs[name]

    @property
    def broken_count(self):
        return self._depcache.broken_count

    @contextmanager
    def actiongroup(self):
        yield

    def get_changes(self):
        return [
            p for p in self._pkgs.values()
            if p.marked_upgrade or p.marked_install or p.marked_delete or p.marked_downgrade
        ]


class _FallbackCache:
    """Minimal cache without _depcache to test mark_upgrade fallback exception guarding."""

    def __init__(self, pkgs):
        self._pkgs = {p.name: p for p in pkgs}
        self.broken_count = 0

    def __contains__(self, name):
        return name in self._pkgs

    def __getitem__(self, name):
        return self._pkgs[name]

    def get_changes(self):
        return [p for p in self._pkgs.values() if p.marked_upgrade]


class ProductionAptSolverTests(unittest.TestCase):
    def test_coupled_multi_package_upgrade_succeeds_and_preserves_auto_installed_flag(self):
        cache = _FakeCache(
            [_FakePkg("libssl3t64", is_auto_installed=True), _FakePkg("openssl", is_auto_installed=False)],
            coupled_pair=("libssl3t64", "openssl"),
        )
        rows = solve_package_upgrades(cache, _FakeAptPkgMod, ["libssl3t64", "openssl"], set())
        self.assertEqual({"libssl3t64", "openssl"}, {r["name"] for r in rows})
        self.assertTrue(all(r["effect"] == "upgrade" for r in rows))
        self.assertEqual({"libssl3t64", "openssl"}, cache._depcache.protected)
        self.assertFalse(cache._depcache.from_user_calls["libssl3t64"])
        self.assertTrue(cache._depcache.from_user_calls["openssl"])

    def test_already_current_package_raises_specific_code_and_detail(self):
        cache = _FakeCache([_FakePkg("curl", installed="8.5.0-2", candidate="8.5.0-2", is_upgradable=False)])
        with self.assertRaises(Rejected) as ctx:
            solve_package_upgrades(cache, _FakeAptPkgMod, ["curl"], set())
        self.assertEqual("packageAlreadyCurrent", ctx.exception.code)
        self.assertIn("curl", ctx.exception.detail)
        self.assertIn("packageAlreadyCurrent", FAILURE_CODES)

    def test_phased_update_and_pinned_blocked_raise_specific_codes(self):
        cache_p = _FakeCache([_FakePkg("distro-info-data")], phased=("distro-info-data",))
        with self.assertRaises(Rejected) as ctx_p:
            solve_package_upgrades(cache_p, _FakeAptPkgMod, ["distro-info-data"], set())
        self.assertEqual("packagePhased", ctx_p.exception.code)

        cache_pin = _FakeCache([_FakePkg("nginx", is_upgradable=False)])
        with self.assertRaises(Rejected) as ctx_pin:
            solve_package_upgrades(cache_pin, _FakeAptPkgMod, ["nginx"], set())
        self.assertEqual("packagePinnedBlocked", ctx_pin.exception.code)

    def test_removal_kept_back_downgrade_and_transitive_held_are_classified(self):
        cache_rm = _FakeCache([_FakePkg("linux-oem"), _FakePkg("linux-old")], requires_removal={"linux-oem": "linux-old"})
        with self.assertRaises(Rejected) as ctx_rm:
            solve_package_upgrades(cache_rm, _FakeAptPkgMod, ["linux-oem"], set())
        self.assertEqual("packageRequiresRemoval", ctx_rm.exception.code)
        self.assertIn("linux-old", ctx_rm.exception.detail)

        cache_kb = _FakeCache([_FakePkg("libfoo1")], kept_back=("libfoo1",))
        with self.assertRaises(Rejected) as ctx_kb:
            solve_package_upgrades(cache_kb, _FakeAptPkgMod, ["libfoo1"], set())
        self.assertEqual("packageDependencyConflict", ctx_kb.exception.code)

        cache_dg = _FakeCache([_FakePkg("app"), _FakePkg("libx")], downgrade_pkg={"app": "libx"})
        with self.assertRaises(Rejected) as ctx_dg:
            solve_package_upgrades(cache_dg, _FakeAptPkgMod, ["app"], set())
        self.assertEqual("unqualifiedTransaction", ctx_dg.exception.code)

        cache_th = _FakeCache([_FakePkg("app"), _FakePkg("docker-ce", held=True)], touch_held={"app": "docker-ce"})
        with self.assertRaises(Rejected) as ctx_th:
            solve_package_upgrades(cache_th, _FakeAptPkgMod, ["app"], {"docker-ce"})
        self.assertEqual("heldPackage", ctx_th.exception.code)
        self.assertIn("docker-ce", ctx_th.exception.detail)

    def test_new_dependency_addition_multiarch_and_native_arch_alias_handling(self):
        cache_add = _FakeCache(
            [_FakePkg("libc6:i386"), _FakePkg("libnew1", installed=None, candidate="1.0-1")],
            add_dep={"libc6:i386": "libnew1"},
        )
        rows = solve_package_upgrades(cache_add, _FakeAptPkgMod, ["libc6:i386"], set())
        by_name = {r["name"]: r for r in rows}
        self.assertEqual("upgrade", by_name["libc6:i386"]["effect"])
        self.assertEqual("add", by_name["libnew1"]["effect"])
        self.assertIsNone(by_name["libnew1"]["installedVersion"])

        cache_alias = _FakeCache([_FakePkg("curl")], aliases={"curl:amd64": "curl"})
        with self.assertRaises(Rejected) as ctx_al:
            solve_package_upgrades(cache_alias, _FakeAptPkgMod, ["curl:amd64"], set())
        self.assertEqual("packageUnavailable", ctx_al.exception.code)
        self.assertIn("curl", ctx_al.exception.detail)

    def test_system_errors_and_post_resolve_broken_count_raise_dependency_conflict(self):
        for kwargs in (
            {"fail_mark_install": True},
            {"fail_resolve": True, "kept_back": ("curl",)},
            {"leave_broken": True},
        ):
            cache = _FakeCache([_FakePkg("curl")], **kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises(Rejected) as ctx:
                solve_package_upgrades(cache, _FakeAptPkgMod, ["curl"], set())
            self.assertEqual("packageDependencyConflict", ctx.exception.code)

        fb_pkg = _FakePkg("curl")
        fb_pkg.raise_on_mark_upgrade = True
        with self.assertRaises(Rejected) as ctx_fb:
            solve_package_upgrades(_FallbackCache([fb_pkg]), _FakeAptPkgMod, ["curl"], set())
        self.assertEqual("packageDependencyConflict", ctx_fb.exception.code)

    def test_rejected_detail_sanitizes_control_chars_truncates_and_keeps_service_canonical(self):
        err = Rejected("packageAlreadyCurrent", " \x1b[31mcurl\r\n" + ("x" * 300))
        self.assertEqual(240, len(err.detail))
        self.assertNotIn("\n", err.detail)
        self.assertNotIn("\x1b", err.detail)

        class _BlockedHost:
            production = True
            machine = "a" * 32
            boot = str(uuid.uuid4())
            policy_hash = "b" * 64

            @contextmanager
            def exclusive(self, wait_seconds=0):
                yield

            def inspect(self, kind, targets):
                raise Rejected("packageAlreadyCurrent", "Already at candidate version (8.5.0-2): curl.")

        with tempfile.TemporaryDirectory() as tmp:
            svc = ActionService(
                _BlockedHost(),
                Journal(Path(tmp) / "journal.sqlite3"),
                clock=lambda: datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc),
            )
            reply = svc.handle({
                "protocol": 1,
                "verb": "inspect",
                "machineId": "a" * 32,
                "kind": "packageUpdate",
                "targets": ["curl"],
            })
            ev = reply["evidence"]
            self.assertEqual(2, len(ev["blockers"]))
            self.assertEqual("The action profile is unavailable: packageAlreadyCurrent.", ev["blockers"][0])
            self.assertIn("curl", ev["blockers"][1])


if __name__ == "__main__":
    unittest.main()
