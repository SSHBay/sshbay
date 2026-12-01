from pathlib import Path
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))

from contract import DefiniteFailure, EffectNotStarted, Rejected
from production_policy import validate_production_policy, valid_production_targets
from sshd_kex import (
    KEX_LINE_9_0_TO_9_8,
    KEX_LINE_9_9_PLUS,
    SSHD_PQ_DROPIN_NAME,
    build_allowlisted_kex_line,
    classify_sshd_kex,
    inspect_sshd_pq_kex,
    parse_sshd_effective_kex,
    parse_sshd_version,
    perform_sshd_pq_kex,
)


class SshdKexReadOnlyTests(unittest.TestCase):
    def test_ubuntu_22_04_openssh_8_9_is_classical_openssh_too_old(self):
        ver = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022\n"
        cfg = (
            "port 22\n"
            "kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256\n"
            "permitrootlogin prohibit-password\n"
        )
        res = classify_sshd_kex(ver, cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status"], "classicalOnly")
        self.assertEqual(res["reason"], "opensshTooOld")
        self.assertEqual(res["pqAlgorithms"], [])

    def test_ubuntu_24_04_openssh_9_6_default_has_sntrup761(self):
        ver = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\n"
        cfg = (
            "kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
            "curve25519-sha256@libssh.org,ecdh-sha2-nistp256\n"
        )
        res = classify_sshd_kex(ver, cfg)
        self.assertEqual(res["status"], "pqEnabled")
        self.assertIsNone(res["reason"])
        self.assertEqual(res["pqAlgorithms"], ["sntrup761x25519-sha512@openssh.com"])

    def test_ubuntu_26_04_openssh_10_x_has_mlkem768(self):
        ver = "OpenSSH_10.0p2 Ubuntu-5, OpenSSL 3.4.0\n"
        cfg = "kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n"
        res = classify_sshd_kex(ver, cfg)
        self.assertEqual(res["status"], "pqEnabled")
        self.assertEqual(res["pqAlgorithms"], ["mlkem768x25519-sha256", "sntrup761x25519-sha512"])

    def test_ubuntu_24_04_custom_kex_override_detected_as_config_override(self):
        ver = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\n"
        cfg = "kexalgorithms curve25519-sha256,diffie-hellman-group16-sha512\n"
        res = classify_sshd_kex(ver, cfg)
        self.assertEqual(res["status"], "classicalOnly")
        self.assertEqual(res["reason"], "configOverride")
        self.assertEqual(res["pqAlgorithms"], [])

    def test_missing_sshd_output_degrades_cleanly_to_unknown(self):
        res = classify_sshd_kex("", "")
        self.assertFalse(res["available"])
        self.assertEqual(res["status"], "unknown")
        self.assertEqual(res["reason"], "unavailable")
        self.assertIsNone(parse_sshd_version("no version"))
        self.assertEqual(parse_sshd_effective_kex("port 22\n"), [])


class SshdPqKexGuidedActionTests(unittest.TestCase):
    def _policy(self, allow_sshd=True):
        pol = {
            "protocol": 1,
            "mode": "production",
            "machineId": "a" * 32,
            "allowedServices": ["nginx.service"],
            "apt": {
                "allowRefresh": True,
                "allowPackageUpdate": True,
                "maxPackagesPerOperation": 20,
                "allowRemovals": False,
                "allowDowngrades": False,
                "allowHeld": False,
            },
        }
        if allow_sshd is not None:
            pol["sshd"] = {"allowPqKexDropIn": allow_sshd}
        return validate_production_policy(pol, "a" * 32)

    def test_policy_validation_and_target_rules(self):
        self._policy(True)
        self._policy(False)
        self._policy(None)
        self.assertTrue(valid_production_targets("configureSshdPqKex", []))
        self.assertFalse(valid_production_targets("configureSshdPqKex", ["ssh.service"]))
        self.assertFalse(valid_production_targets("serviceRestart", ["ssh.service"]))
        self.assertFalse(valid_production_targets("serviceRestart", ["sshd.service"]))

    def test_allowlisted_kex_lines_match_openssh_versions(self):
        self.assertEqual(build_allowlisted_kex_line("OpenSSH_9.6p1 Ubuntu"), KEX_LINE_9_0_TO_9_8)
        self.assertEqual(build_allowlisted_kex_line("OpenSSH_9.9p1 Ubuntu"), KEX_LINE_9_9_PLUS)
        self.assertEqual(build_allowlisted_kex_line("OpenSSH_10.0p2 Ubuntu"), KEX_LINE_9_9_PLUS)
        with self.assertRaises(Rejected) as ctx:
            build_allowlisted_kex_line("OpenSSH_8.9p1 Ubuntu")
        self.assertEqual(ctx.exception.code, "sshdUnsupportedVersion")

    def test_inspect_gates_policy_version_and_already_enabled(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "sshd_config"
            ddir = root / "sshd_config.d"
            ddir.mkdir()
            cfg.write_text("Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8")

            override_probe = lambda: classify_sshd_kex("OpenSSH_9.6p1 Ubuntu\n", "kexalgorithms curve25519-sha256\n")
            with self.assertRaises(Rejected) as disabled:
                inspect_sshd_pq_kex(self._policy(False), sshd_config=cfg, dropin_dir=ddir, probe_fn=override_probe, check_root=False)
            self.assertEqual(disabled.exception.code, "sshdPolicyDisabled")

            old_probe = lambda: classify_sshd_kex("OpenSSH_8.9p1 Ubuntu\n", "kexalgorithms curve25519-sha256\n")
            with self.assertRaises(Rejected) as too_old:
                inspect_sshd_pq_kex(self._policy(True), sshd_config=cfg, dropin_dir=ddir, probe_fn=old_probe, check_root=False)
            self.assertEqual(too_old.exception.code, "sshdUnsupportedVersion")

            pq_probe = lambda: classify_sshd_kex("OpenSSH_9.6p1 Ubuntu\n", "kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n")
            with self.assertRaises(Rejected) as already:
                inspect_sshd_pq_kex(self._policy(True), sshd_config=cfg, dropin_dir=ddir, probe_fn=pq_probe, check_root=False)
            self.assertEqual(already.exception.code, "sshdAlreadyPqEnabled")

    def test_perform_writes_validates_reloads_and_rolls_back_on_sshd_t_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "sshd_config"
            ddir = root / "sshd_config.d"
            ddir.mkdir()
            cfg.write_text("Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8")
            pol = self._policy(True)

            # Case 1: sshd -t fails -> drop-in removed and NO systemctl reload called.
            calls = []
            def failing_runner(argv, timeout=10):
                calls.append(argv)
                if argv == ["/usr/sbin/sshd", "-t"]:
                    raise Rejected("commandFailed")
                return "active"

            pre_probe = lambda: classify_sshd_kex("OpenSSH_9.6p1 Ubuntu\n", "kexalgorithms curve25519-sha256\n")
            baseline = inspect_sshd_pq_kex(pol, sshd_config=cfg, dropin_dir=ddir, probe_fn=pre_probe, check_root=False)
            with self.assertRaises(DefiniteFailure) as fail_ctx:
                perform_sshd_pq_kex(pol, {"baseline": baseline}, sshd_config=cfg, dropin_dir=ddir, probe_fn=pre_probe, runner=failing_runner, check_root=False)
            self.assertEqual(fail_ctx.exception.code, "sshdConfigInvalid")
            self.assertFalse((ddir / SSHD_PQ_DROPIN_NAME).exists())
            self.assertEqual(calls, [["/usr/sbin/sshd", "-t"]])

            # Case 2: Happy path -> writes 05-sshbay-pq-kex.conf, passes sshd -t/-T, calls systemctl reload (never restart).
            ok_calls = []
            def dynamic_probe():
                if (ddir / SSHD_PQ_DROPIN_NAME).exists():
                    return classify_sshd_kex("OpenSSH_9.9p1 Ubuntu\n", "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n")
                return classify_sshd_kex("OpenSSH_9.9p1 Ubuntu\n", "kexalgorithms curve25519-sha256\n")

            def ok_runner(argv, timeout=10):
                ok_calls.append(argv)
                if "--property=LoadState" in argv:
                    return "loaded\n"
                if "--property=ActiveState" in argv:
                    return "active\n"
                return ""

            baseline2 = inspect_sshd_pq_kex(pol, sshd_config=cfg, dropin_dir=ddir, probe_fn=dynamic_probe, check_root=False)
            perform_sshd_pq_kex(pol, {"baseline": baseline2}, sshd_config=cfg, dropin_dir=ddir, probe_fn=dynamic_probe, runner=ok_runner, check_root=False)
            written = (ddir / SSHD_PQ_DROPIN_NAME).read_text(encoding="ascii")
            self.assertIn("mlkem768x25519-sha256", written)
            self.assertIn("curve25519-sha256", written)
            self.assertIn(["/usr/bin/systemctl", "reload", "--", "ssh.service"], ok_calls)
            self.assertFalse(any("restart" in c for c in ok_calls))

            # Case 3: Evidence changed before execution -> EffectNotStarted.
            with self.assertRaises(EffectNotStarted):
                perform_sshd_pq_kex(pol, {"baseline": baseline2}, sshd_config=cfg, dropin_dir=ddir, probe_fn=dynamic_probe, runner=ok_runner, check_root=False)


if __name__ == "__main__":
    unittest.main()
