"""OpenSSH server (sshd) Post-Quantum KEX read-only probe and guided drop-in action (OS-15 Phase 3).

Read-only probe inspects `sshd -V` and `sshd -T` without modifying files.
Guided action `configureSshdPqKex` writes ONLY the allowlisted root-owned drop-in
`/etc/ssh/sshd_config.d/05-sshbay-pq-kex.conf`, validates with `sshd -t` and `sshd -T`
before any reload, reloads (never restarts) `ssh.service`/`sshd.service`, and rolls back
automatically if validation or post-reload checks fail.
"""

import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess

from contract import DefiniteFailure, EffectNotStarted, Rejected, require
from linux_host import file_hash, root_path, run

PQ_HYBRID_ALGORITHMS = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem1024nistp384-sha384",
)

SSHD_CONFIG_PATH = Path("/etc/ssh/sshd_config")
SSHD_DROPIN_DIR = Path("/etc/ssh/sshd_config.d")
SSHD_PQ_DROPIN_NAME = "05-sshbay-pq-kex.conf"
SSHD_PQ_DROPIN_PATH = SSHD_DROPIN_DIR / SSHD_PQ_DROPIN_NAME

KEX_LINE_9_9_PLUS = (
    "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,"
    "sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
    "curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,"
    "diffie-hellman-group18-sha512"
)
KEX_LINE_9_0_TO_9_8 = (
    "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
    "curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,"
    "diffie-hellman-group18-sha512"
)

_VER_RE = re.compile(r"OpenSSH_(\d+)\.(\d+)")
_INCLUDE_DROPIN_RE = re.compile(r"(?im)^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf\b")


def parse_sshd_version(raw: str) -> str | None:
    for line in (raw or "").splitlines():
        stripped = line.strip()
        if "OpenSSH_" in stripped:
            return stripped[:120]
    return None


def parse_sshd_major_minor(version_str: str | None) -> tuple[int, int] | None:
    if not version_str:
        return None
    m = _VER_RE.search(version_str)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def parse_sshd_effective_kex(raw: str) -> list[str]:
    for line in (raw or "").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("kexalgorithms "):
            val = stripped.split(" ", 1)[1].strip()
            return [alg.strip() for alg in val.split(",") if alg.strip()]
    return []


def build_allowlisted_kex_line(version_str: str | None) -> str:
    mm = parse_sshd_major_minor(version_str)
    require(mm is not None and mm[0] >= 9, "sshdUnsupportedVersion")
    major, minor = mm
    if major >= 10 or (major == 9 and minor >= 9):
        return KEX_LINE_9_9_PLUS
    return KEX_LINE_9_0_TO_9_8


def render_dropin_bytes(version_str: str | None) -> tuple[str, bytes]:
    kex_line = build_allowlisted_kex_line(version_str)
    body = (
        "# Managed by SSHBay guided action (configureSshdPqKex, OS-15)\n"
        "# Enables post-quantum hybrid KEX with classical curve25519 fallback.\n"
        f"{kex_line}\n"
    )
    return kex_line, body.encode("ascii")


def classify_sshd_kex(version_output: str, config_test_output: str) -> dict:
    version = parse_sshd_version(version_output)
    effective = parse_sshd_effective_kex(config_test_output)
    pq_enabled = [alg for alg in effective if alg in PQ_HYBRID_ALGORITHMS]
    major_minor = parse_sshd_major_minor(version)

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


def inspect_sshd_kex(timeout: float = 5.0, sshd_bin: str = "/usr/sbin/sshd") -> dict:
    """Best-effort read-only probe of local sshd version and effective KexAlgorithms."""
    ver_out = ""
    cfg_out = ""
    try:
        p_ver = subprocess.run(
            [sshd_bin, "-V"],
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
            [sshd_bin, "-T"],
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


def _hash_dropin_dir(dropin_dir: Path, check_root: bool = True) -> str:
    if check_root:
        root_path(dropin_dir, True)
    else:
        info = dropin_dir.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode), "sshdDropInUnsafe")
    h = hashlib.sha256()
    entries = sorted(dropin_dir.iterdir(), key=lambda p: p.name)
    require(len(entries) <= 64, "sshdDropInUnsafe")
    for entry in entries:
        if entry.name.endswith(".conf"):
            if check_root:
                digest_hex = file_hash(entry)
            else:
                st = entry.lstat()
                require(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode), "sshdDropInUnsafe")
                digest_hex = hashlib.sha256(entry.read_bytes()).hexdigest()
            h.update(entry.name.encode("utf-8"))
            h.update(b"\0")
            h.update(digest_hex.encode("ascii"))
    return h.hexdigest()


def inspect_sshd_pq_kex(
    policy: dict,
    *,
    sshd_config: Path = SSHD_CONFIG_PATH,
    dropin_dir: Path = SSHD_DROPIN_DIR,
    probe_fn=inspect_sshd_kex,
    check_root: bool = True,
) -> dict:
    """Computes deterministic dry-run evidence for allowlisted `configureSshdPqKex` drop-in."""
    sshd_pol = policy.get("sshd")
    require(isinstance(sshd_pol, dict) and sshd_pol.get("allowPqKexDropIn") is True, "sshdPolicyDisabled")

    if check_root:
        root_path(sshd_config)
        cfg_hash = file_hash(sshd_config)
    else:
        st = sshd_config.lstat()
        require(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode), "sshdDropInUnsafe")
        cfg_hash = hashlib.sha256(sshd_config.read_bytes()).hexdigest()

    cfg_text = sshd_config.read_text(encoding="utf-8", errors="replace")
    require(_INCLUDE_DROPIN_RE.search(cfg_text) is not None, "sshdDropInUnsafe")

    target_dropin = dropin_dir / SSHD_PQ_DROPIN_NAME
    if target_dropin.is_symlink():
        raise Rejected("sshdDropInUnsafe")
    dropin_dir_hash = _hash_dropin_dir(dropin_dir, check_root=check_root)

    posture = probe_fn()
    require(posture.get("available") is True, "sshdUnsupportedVersion")
    version = posture.get("sshdVersion")
    mm = parse_sshd_major_minor(version)
    require(mm is not None and mm[0] >= 9, "sshdUnsupportedVersion")
    if posture.get("status") == "pqEnabled":
        raise Rejected("sshdAlreadyPqEnabled")

    kex_line, dropin_bytes = render_dropin_bytes(version)
    return {
        "sshdConfigSha256": cfg_hash,
        "dropInDirSha256": dropin_dir_hash,
        "sshdVersion": version,
        "currentEffectiveKex": posture.get("effectiveKex", [])[:12],
        "targetDropIn": str(target_dropin),
        "proposedKexLine": kex_line,
        "proposedDropInSha256": hashlib.sha256(dropin_bytes).hexdigest(),
    }


def _restore_dropin(target_dropin: Path, prev_bytes: bytes | None, check_root: bool) -> None:
    tmp = target_dropin.parent / (".sshbay-pq-kex-rollback.tmp")
    try:
        if prev_bytes is None:
            if target_dropin.exists() or target_dropin.is_symlink():
                target_dropin.unlink()
        else:
            tmp.write_bytes(prev_bytes)
            if check_root:
                os.chown(tmp, 0, 0)
            os.chmod(tmp, 0o600)
            os.replace(tmp, target_dropin)
    except OSError:
        pass
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _select_ssh_unit(runner=run) -> str:
    for unit in ("ssh.service", "sshd.service"):
        try:
            out = runner(["/usr/bin/systemctl", "show", "--property=LoadState", "--value", "--", unit], timeout=5)
            if out.strip() == "loaded":
                return unit
        except Rejected:
            continue
    return "ssh.service"


def perform_sshd_pq_kex(
    policy: dict,
    manifest: dict,
    *,
    sshd_config: Path = SSHD_CONFIG_PATH,
    dropin_dir: Path = SSHD_DROPIN_DIR,
    probe_fn=inspect_sshd_kex,
    runner=run,
    check_root: bool = True,
) -> None:
    """Applies the allowlisted PQ-KEX drop-in with pre-reload `sshd -t`/`-T` validation and automatic rollback."""
    try:
        baseline_now = inspect_sshd_pq_kex(
            policy,
            sshd_config=sshd_config,
            dropin_dir=dropin_dir,
            probe_fn=probe_fn,
            check_root=check_root,
        )
    except EffectNotStarted:
        raise
    except Rejected as error:
        raise EffectNotStarted(error.code, "preconditions") from error

    if baseline_now != manifest.get("baseline"):
        raise EffectNotStarted("evidenceChanged", "preconditions")

    target_dropin = dropin_dir / SSHD_PQ_DROPIN_NAME
    prev_bytes = target_dropin.read_bytes() if target_dropin.exists() else None
    _, dropin_bytes = render_dropin_bytes(baseline_now["sshdVersion"])
    tmp_path = dropin_dir / ".05-sshbay-pq-kex.conf.tmp"

    try:
        tmp_path.write_bytes(dropin_bytes)
        if check_root:
            os.chown(tmp_path, 0, 0)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target_dropin)
    except OSError as error:
        _restore_dropin(target_dropin, prev_bytes, check_root)
        raise DefiniteFailure("sshdDropInUnsafe", "execution") from error

    # Validate syntax (`sshd -t`) and effective PQ KEX (`sshd -T`) BEFORE reloading sshd.
    try:
        runner(["/usr/sbin/sshd", "-t"], timeout=10)
        post_check = probe_fn()
        if post_check.get("status") != "pqEnabled":
            raise Rejected("sshdConfigInvalid")
    except Rejected as error:
        _restore_dropin(target_dropin, prev_bytes, check_root)
        raise DefiniteFailure("sshdConfigInvalid", "execution") from error

    unit = _select_ssh_unit(runner=runner)
    try:
        runner(["/usr/bin/systemctl", "reload", "--", unit], timeout=30)
        state = runner(["/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "--", unit], timeout=5).strip()
        post_reload = probe_fn()
        if state != "active" or post_reload.get("status") != "pqEnabled":
            raise Rejected("verificationFailed")
    except Rejected as error:
        _restore_dropin(target_dropin, prev_bytes, check_root)
        try:
            runner(["/usr/bin/systemctl", "reload", "--", unit], timeout=15)
        except Rejected:
            pass
        raise DefiniteFailure("verificationFailed", "execution") from error
