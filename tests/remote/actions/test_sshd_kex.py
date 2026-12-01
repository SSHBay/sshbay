from pathlib import Path
import sys
import unittest

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))

from sshd_kex import classify_sshd_kex, parse_sshd_effective_kex, parse_sshd_version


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


if __name__ == "__main__":
    unittest.main()
