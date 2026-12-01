"""Read-only OpenSSH server (sshd) Post-Quantum KEX capability probe (OS-15 Phase 3).

Inspects `sshd -V` and `sshd -T` effective `kexalgorithms` without modifying any files
or touching `ssh.service`.
"""

import re
import subprocess

PQ_HYBRID_ALGORITHMS = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem1024nistp384-sha384",
)

_VER_RE = re.compile(r"OpenSSH_(\d+)\.(\d+)")


def parse_sshd_version(raw: str) -> str | None:
    for line in (raw or "").splitlines():
        stripped = line.strip()
        if "OpenSSH_" in stripped:
            return stripped[:120]
    return None


def parse_sshd_effective_kex(raw: str) -> list[str]:
    for line in (raw or "").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("kexalgorithms "):
            val = stripped.split(" ", 1)[1].strip()
            return [alg.strip() for alg in val.split(",") if alg.strip()]
    return []


def classify_sshd_kex(version_output: str, config_test_output: str) -> dict:
    version = parse_sshd_version(version_output)
    effective = parse_sshd_effective_kex(config_test_output)
    pq_enabled = [alg for alg in effective if alg in PQ_HYBRID_ALGORITHMS]

    major_minor = None
    if version:
        m = _VER_RE.search(version)
        if m:
            major_minor = (int(m.group(1)), int(m.group(2)))

    if pq_enabled:
        status = "pqEnabled"
        reason = None
    elif not effective:
        status = "unknown"
        reason = "unavailable"
    elif major_minor is not None and major_minor[0] >= 9:
        status = "classicalOnly"
        reason = "configOverride"
    elif major_minor is not None:
        status = "classicalOnly"
        reason = "opensshTooOld"
    else:
        status = "classicalOnly"
        reason = "unknown"

    return {
        "available": bool(version or effective),
        "sshdVersion": version,
        "status": status,
        "reason": reason,
        "pqAlgorithms": pq_enabled,
        "effectiveKex": effective[:24],
    }


def inspect_sshd_kex(timeout: float = 5.0) -> dict:
    """Best-effort read-only probe of local sshd version and effective KexAlgorithms."""
    sshd = "/usr/sbin/sshd"
    ver_out = ""
    cfg_out = ""
    try:
        p_ver = subprocess.run(
            [sshd, "-V"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        ver_out = (p_ver.stderr or "") + "\n" + (p_ver.stdout or "")
    except OSError:
        return classify_sshd_kex("", "")
    try:
        p_cfg = subprocess.run(
            [sshd, "-T"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if p_cfg.returncode == 0:
            cfg_out = p_cfg.stdout or ""
    except OSError:
        cfg_out = ""
    return classify_sshd_kex(ver_out, cfg_out)
