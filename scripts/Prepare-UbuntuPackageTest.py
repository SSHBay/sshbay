#!/usr/bin/python3
"""Explicit root-console preparation; downloads evidence, never installs a package."""

import argparse
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
import http.client
import io
import json
import lzma
import os
from pathlib import Path
import re
import signal
import sqlite3
import ssl
import stat
import subprocess
import sys
import tarfile
import time
from urllib.parse import urlsplit

HOST = "archive.ubuntu.com"
BASE = "https://" + HOST + "/ubuntu/"
RELEASE_URL = BASE + "dists/noble-updates/InRelease"
INDEX_NAME = "main/binary-amd64/Packages.xz"
PACKAGE = "distro-info-data"
MAX_NETWORK = 20 * 1024 * 1024
MAX_INDEX_CONTENT = 64 * 1024 * 1024
MAX_ARCHIVE = 1024 * 1024
KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
PROFILE_ROOT = Path("/var/lib/sshbay-actions/ubuntu-noble-distro-info-data")
PHASE = "plan"


class PreparationError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def require(condition: bool, code: str) -> None:
    if not condition:
        raise PreparationError(code)


class Budget:
    def __init__(self, remaining: int = MAX_NETWORK) -> None:
        self.remaining = remaining


def fetch(url: str, limit: int, budget: Budget, expected_size: int | None = None) -> bytes:
    address = urlsplit(url)
    require(address.scheme == "https" and address.netloc == HOST and not address.query
            and not address.fragment and address.path.startswith("/ubuntu/")
            and re.fullmatch(r"/[A-Za-z0-9._/+~:-]+", address.path) is not None
            and all(part not in (".", "..", "") for part in address.path.split("/")[1:]), "downloadAddressRejected")
    require(0 < limit <= MAX_NETWORK and (expected_size is None or 0 < expected_size <= limit), "downloadLimit")
    connection = http.client.HTTPSConnection(HOST, timeout=20, context=ssl.create_default_context())
    deadline = time.monotonic() + 90
    try:
        connection.request("GET", address.path, headers={"Accept-Encoding": "identity", "User-Agent": "SSHBay-GuestQualification/1"})
        response = connection.getresponse()
        require(response.status == 200 and response.getheader("Content-Encoding") in (None, "identity"), "downloadResponseRejected")
        declared = response.getheader("Content-Length")
        if declared is not None:
            require(declared.isdecimal() and 0 < int(declared) <= min(limit, budget.remaining), "downloadLimit")
            require(expected_size is None or int(declared) == expected_size, "downloadLengthMismatch")
        output = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "downloadTimeout")
            if connection.sock is not None:
                connection.sock.settimeout(min(20, remaining))
            chunk = response.read(min(65536, limit - len(output) + 1))
            if not chunk:
                break
            budget.remaining -= len(chunk)
            output.extend(chunk)
            require(budget.remaining >= 0 and len(output) <= limit, "downloadLimit")
        require(output and (expected_size is None or len(output) == expected_size)
                and (declared is None or len(output) == int(declared)), "downloadLengthMismatch")
        return bytes(output)
    finally:
        connection.close()


def fields(text: str, limit: int = 65536) -> dict[str, str]:
    require(0 < len(text) <= limit, "metadataLimit")
    result, seen, current = {}, set(), None
    for line in text.splitlines():
        require(len(line) <= 8192, "metadataLimit")
        if line.startswith((" ", "\t")):
            require(current is not None, "invalidMetadata")
            result[current] += "\n" + line[1:]
        else:
            require(":" in line, "invalidMetadata")
            key, value = line.split(":", 1)
            require(re.fullmatch(r"[A-Za-z0-9-]+", key) is not None and key.lower() not in seen, "invalidMetadata")
            result[key], current = value.strip(), key
            seen.add(key.lower())
    return result


def release_metadata(inrelease: bytes, status: str, now: datetime) -> dict[str, object]:
    statuses = [line.split()[1:] for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    forbidden = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "KEYEXPIRED", "KEYREVOKED", "SIGEXPIRED", "NO_PUBKEY", "NODATA", "FAILURE"}
    require(all(row and row[0] not in forbidden for row in statuses)
            and sum(row[0] == "GOODSIG" for row in statuses) == 1, "archiveSignatureRejected")
    valid = [row for row in statuses if row[0] == "VALIDSIG"]
    require(len(valid) == 1 and len(valid[0]) in (10, 11), "archiveSignatureRejected")
    signature = valid[0]
    fingerprint = signature[-1] if len(signature) == 11 else signature[1]
    require(all(re.fullmatch(r"(?:[A-F0-9]{40}|[A-F0-9]{64})", value) is not None for value in (fingerprint, signature[1]))
            and signature[8] in ("8", "9", "10", "11") and signature[9] == "01", "archiveSignatureRejected")
    require(signature[3].isdecimal(), "archiveSignatureRejected")
    signed_at = datetime.fromtimestamp(int(signature[3]), timezone.utc)
    require(now - timedelta(days=7) <= signed_at <= now + timedelta(minutes=5), "archiveSignatureTimeRejected")
    text = inrelease.decode("utf-8").replace("\r\n", "\n")
    require("\r" not in text and text.startswith("-----BEGIN PGP SIGNED MESSAGE-----\nHash: ")
            and text.count("-----BEGIN PGP SIGNATURE-----\n") == 1
            and text.rstrip().endswith("-----END PGP SIGNATURE-----") and "\n\n" in text, "invalidSignedMetadata")
    header, body = text.split("\n\n", 1)
    require(len(header.splitlines()) == 2, "invalidSignedMetadata")
    body = body.split("-----BEGIN PGP SIGNATURE-----\n", 1)[0]
    require(all(not line.startswith("-") or line.startswith("- ") for line in body.splitlines()), "invalidSignedMetadata")
    release = fields("\n".join(line[2:] if line.startswith("- ") else line for line in body.splitlines()), MAX_ARCHIVE)
    require(all(release.get(key) == value for key, value in
                {"Origin": "Ubuntu", "Label": "Ubuntu", "Suite": "noble-updates", "Codename": "noble"}.items())
            and "amd64" in release.get("Architectures", "").split() and "main" in release.get("Components", "").split(), "releasePolicyRejected")
    release_date = parsedate_to_datetime(release["Date"])
    valid_until = parsedate_to_datetime(release["Valid-Until"]) if "Valid-Until" in release else None
    require(release_date.tzinfo is not None and now - timedelta(days=7) <= release_date <= now + timedelta(minutes=5)
            and signed_at >= release_date - timedelta(minutes=5), "releaseTimeRejected")
    if valid_until is not None:
        require(valid_until.tzinfo is not None and valid_until > now, "releaseTimeRejected")
    expiry = min([now + timedelta(hours=24), release_date + timedelta(days=7)] + ([valid_until] if valid_until else []))
    require(expiry > now + timedelta(minutes=5), "releaseTimeRejected")
    entries = [line.split() for line in release.get("SHA256", "").splitlines() if line.strip()]
    matches = [row for row in entries if len(row) == 3 and row[2] == INDEX_NAME]
    require(len(matches) == 1 and re.fullmatch("[a-f0-9]{64}", matches[0][0]) is not None
            and matches[0][1].isdecimal() and 0 < int(matches[0][1]) <= MAX_NETWORK - MAX_ARCHIVE, "indexHashUnavailable")
    return {"indexSha256": matches[0][0], "indexBytes": int(matches[0][1]), "releaseDate": release_date,
            "validUntil": valid_until, "expiresAt": expiry, "signerFingerprint": fingerprint}


def package_record(compressed: bytes, version: str) -> dict[str, str]:
    decoder = lzma.LZMADecompressor(memlimit=128 * 1024 * 1024)
    content = decoder.decompress(compressed, max_length=MAX_INDEX_CONTENT + 1)
    require(len(content) <= MAX_INDEX_CONTENT and decoder.eof and not decoder.unused_data, "indexDecompressionLimit")
    matches = []
    for paragraph in content.decode("utf-8").replace("\r\n", "\n").split("\n\n"):
        # Ubuntu indexes contain unrelated records with very long dependency
        # fields. Apply the strict record limits only to the selected package;
        # case-insensitive detection prevents malformed target fields hiding.
        identities = (line.partition(":") for line in paragraph.splitlines())
        if not any(key.lower() == "package" and separator and value.strip().lower() == PACKAGE
                   for key, separator, value in identities):
            continue
        row = fields(paragraph.strip("\n"))
        require(row.get("Package") == PACKAGE and re.fullmatch(r"[0-9][A-Za-z0-9.+:~\-]{0,127}",
                                                               row.get("Version", "")) is not None, "packagePolicyRejected")
        if row.get("Version") == version:
            matches.append(row)
    require(len(matches) == 1, "exactPackageUnavailable")
    row = matches[0]
    require(row.get("Architecture") == "all" and all(value == "no" for key, value in row.items() if key.lower() in ("essential", "protected"))
            and row.get("Filename") == "pool/main/d/distro-info-data/distro-info-data_" + version + "_all.deb"
            and re.fullmatch("[a-f0-9]{64}", row.get("SHA256", "")) is not None
            and row.get("Size", "").isdecimal() and 0 < int(row["Size"]) <= MAX_ARCHIVE, "packagePolicyRejected")
    return row


def audit_tar(data: bytes, controls: bool) -> dict[str, bytes]:
    result, count, total = {}, 0, 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for item in archive:
            count += 1
            require(count <= 128 and item.uid == item.gid == 0 and not item.mode & 0o7022 and not item.pax_headers, "archiveEntryRejected")
            name = item.name[2:] if item.name.startswith("./") else item.name
            if name in ("", ".") and item.isdir():
                continue
            require(len(name) <= 255 and re.fullmatch(r"[A-Za-z0-9._/+~-]+", name) is not None and not name.startswith("/")
                    and all(part not in ("", ".", "..") for part in name.split("/")), "archivePathRejected")
            path = "/" + name
            allowed = name in ("control", "md5sums") if controls else (
                path.startswith("/usr/share/distro-info/") or path.startswith("/usr/share/doc/distro-info-data/"))
            if item.isdir():
                require(not controls and path in ("/usr", "/usr/share", "/usr/share/doc", "/usr/share/distro-info", "/usr/share/doc/distro-info-data"), "archivePathRejected")
                continue
            require(controls or path.rsplit("/", 1)[0] in ("/usr/share/distro-info", "/usr/share/doc/distro-info-data"), "archivePathRejected")
            require(item.isfile() and allowed and not item.mode & 0o111 and 0 <= item.size <= MAX_ARCHIVE, "archiveEntryRejected")
            key = name if controls else path
            require(key not in result and len(result) < 32, "archiveEntryRejected")
            total += item.size
            require(total <= 4 * MAX_ARCHIVE, "archiveContentLimit")
            source = archive.extractfile(item)
            require(source is not None, "archiveEntryRejected")
            value = source.read(item.size + 1)
            require(len(value) == item.size, "archiveContentLimit")
            result[key] = value
        require(not any(data[archive.offset:]), "archiveTrailingContent")
    require(bool(result), "emptyArchive")
    return result


def review_controls(controls: dict[str, bytes], payload: dict[str, bytes], version: str) -> None:
    require(set(controls) == {"control", "md5sums"}, "packageControlsRejected")
    control = fields(controls["control"].decode())
    require(all(control.get(key) == value for key, value in {"Package": PACKAGE, "Version": version, "Architecture": "all"}.items())
            and all(value == "no" for key, value in control.items() if key.lower() in ("essential", "protected"))
            and not any(key.lower() in {"filename", "size", "sha256", "sha1", "md5sum", "conffiles", "triggers-pending", "triggers-awaited"}
                        for key in control), "packageControlsRejected")
    relations = {key.lower(): value for key, value in control.items()}
    require(not any(relations.get(key) for key in ("depends", "pre-depends", "conflicts", "replaces"))
            and relations.get("breaks", "") in ("", "distro-info (<< 1.0~)"), "packageRelationsRejected")
    checksums = {}
    for line in controls["md5sums"].decode("ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{32})  ([A-Za-z0-9._/+~-]+)", line)
        require(match is not None and "/" + match[2] not in checksums, "payloadManifestRejected")
        checksums["/" + match[2]] = match[1]
    require(checksums == {name: hashlib.md5(data, usedforsecurity=False).hexdigest() for name, data in payload.items()}, "payloadManifestRejected")


def command_bytes(arguments: list[str], limit: int, seconds: int = 15) -> bytes:
    process = subprocess.Popen(["/usr/bin/timeout", "--signal=TERM", "--kill-after=1s", str(seconds) + "s", *arguments],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               start_new_session=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C"})
    try:
        value = process.stdout.read(limit + 1)
        require(len(value) <= limit, "nativeOutputLimit")
        require(process.wait(timeout=seconds + 2) == 0, "nativeCommandFailed")
        return value
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        process.stdout.close()


def verify_release_signature(release_path: Path) -> tuple[str, str]:
    from linux_host import root_path, safe_bytes
    root_path(KEYRING)
    owner = command_bytes(["/usr/bin/dpkg-query", "-S", str(KEYRING)], 1024).decode().strip()
    require(owner == "ubuntu-keyring: " + str(KEYRING)
            and command_bytes(["/usr/bin/dpkg", "--verify", "ubuntu-keyring"], 65536).strip() == b"", "keyringProvenanceRejected")
    keyring_hash = hashlib.sha256(safe_bytes(KEYRING, MAX_ARCHIVE)).hexdigest()
    status = command_bytes(["/usr/bin/gpgv", "--status-fd", "1", "--keyring", str(KEYRING), str(release_path)], 65536).decode()
    require(hashlib.sha256(safe_bytes(KEYRING, MAX_ARCHIVE)).hexdigest() == keyring_hash, "keyringChangedDuringVerification")
    return status, keyring_hash


def write_file(path: Path, content: bytes, mode: int = 0o644) -> None:
    with path.open("xb") as output:
        os.chmod(path, mode)
        output.write(content)
        output.flush()
        os.fsync(output.fileno())


def publish_profile(root: Path, destination: Path, content: bytes) -> None:
    candidate = root / "profile.candidate.json"
    write_file(candidate, content, 0o600)
    # An atomic, non-overwriting publication; keep the candidate as evidence.
    os.link(candidate, destination, follow_symlinks=False)
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def prepare_archive_partial(root: Path) -> None:
    import pwd
    from linux_host import root_path
    try:
        account = pwd.getpwnam("_apt")
    except KeyError as error:
        raise PreparationError("aptSandboxIdentityRejected") from error
    require(account.pw_name == "_apt" and type(account.pw_uid) is int and account.pw_uid > 0, "aptSandboxIdentityRejected")
    parent = root / "cache" / "archives"
    root_path(parent, True)
    partial = parent / "partial"
    partial.mkdir(mode=0o700)
    descriptor = os.open(partial, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchown(descriptor, account.pw_uid, 0)
        os.fchmod(descriptor, 0o700)
        observed = os.fstat(descriptor)
        require(stat.S_ISDIR(observed.st_mode) and stat.S_IMODE(observed.st_mode) == 0o700
                and observed.st_uid == account.pw_uid and observed.st_gid == 0, "aptSandboxDirectoryRejected")
    finally:
        os.close(descriptor)


def qualify_and_publish(host: object, profile: dict, root: Path, destination: Path, source: Path) -> None:
    global PHASE
    from apt.progress.base import AcquireProgress
    from contract import canonical
    from ubuntu_backend import UbuntuBackend
    from ubuntu_policy import validate_policy
    PHASE = "offlineResolution"
    backend = UbuntuBackend(host, policy_override=profile)
    require(backend.apt.Cache().update(AcquireProgress(), sources_list=str(source)), "privateIndexPreparationFailed")
    backend.inspect()
    validate_policy(profile)
    PHASE = "profileActivation"
    publish_profile(root, destination, canonical(profile))


def apply(args: argparse.Namespace) -> dict[str, object]:
    global PHASE
    PHASE = "guestIdentity"
    require(os.name == "posix" and os.geteuid() == 0 and os.environ.get("WSL_DISTRO_NAME") == "SSHBay-SSH-Test"
            and not os.environ.get("SSH_CONNECTION") and not os.environ.get("SSH_CLIENT"), "testGuestRequired")
    require(all(re.fullmatch("[a-f0-9]{32}", value or "") for value in (args.machine_id, args.provision_id))
            and re.fullmatch("[a-f0-9]{64}", args.expected_hooks_sha256 or "") is not None
            and all(re.fullmatch(r"[A-Za-z0-9.+:~\-]{1,128}", value or "") for value in (args.installed_version, args.candidate_version)), "exactPreparationInputsRequired")
    code = Path("/usr/local/lib/sshbay-actions")
    for path in [*reversed(code.parents), code, *[code / (name + ".py") for name in ("contract", "linux_host", "ubuntu_policy", "ubuntu_backend")]]:
        info = path.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022 and not path.is_symlink()
                and (stat.S_ISREG(info.st_mode) if path.suffix == ".py" else stat.S_ISDIR(info.st_mode)), "unsafeInstalledHelper")
    sys.path.insert(0, str(code))
    from contract import digest
    from linux_host import LinuxHost, root_path
    from ubuntu_policy import (ROOT_DIR, PROFILE_PATH, SOURCE_PATH, LISTS_DIR, ARCHIVE_PATH,
                               installed_controls, installed_paths, read_apt_hooks, trigger_state, validate_policy)
    host = LinuxHost()
    require(host.machine == args.machine_id and host.policy["provisionId"] == args.provision_id, "testIdentityMismatch")
    require(ROOT_DIR == PROFILE_ROOT and not ROOT_DIR.exists() and not ROOT_DIR.is_symlink(), "profileAlreadyPrepared")
    root_path(ROOT_DIR.parent, True)
    os.umask(0o077)
    with host.exclusive():
        with sqlite3.connect("file:/var/lib/sshbay-actions/state/journal.sqlite3?mode=ro", uri=True) as journal:
            require(journal.execute("SELECT count(*) FROM operations WHERE status IN ('accepted','running','unknown')").fetchone()[0] == 0, "unresolvedActionExists")
        require(command_bytes(["/usr/bin/dpkg", "--audit"], 65536).strip() == b"", "packageStateInvalid")
        hooks = read_apt_hooks()
        require(digest(hooks) == args.expected_hooks_sha256, "aptHookReviewMismatch")
        old_controls = installed_controls()
        version = command_bytes(["/usr/bin/dpkg-query", "-W", "-f=${Version}", PACKAGE], 256).decode()
        require(version == args.installed_version, "installedVersionChanged")
        ROOT_DIR.mkdir(mode=0o755)
        os.chmod(ROOT_DIR, 0o755)
        for directory in (ROOT_DIR / "repository", ROOT_DIR / "evidence", LISTS_DIR, LISTS_DIR / "partial",
                          ROOT_DIR / "cache", ROOT_DIR / "cache" / "archives"):
            directory.mkdir(mode=0o755)
            os.chmod(directory, 0o755)
        prepare_archive_partial(ROOT_DIR)
        PHASE = "authenticatedMetadata"
        budget, now = Budget(), datetime.now(timezone.utc)
        inrelease = fetch(RELEASE_URL, MAX_ARCHIVE, budget)
        release_path = ROOT_DIR / "evidence" / "InRelease"
        write_file(release_path, inrelease)
        status, keyring_hash = verify_release_signature(release_path)
        release = release_metadata(inrelease, status, now)
        index = fetch(BASE + "dists/noble-updates/" + INDEX_NAME, int(release["indexBytes"]), budget, int(release["indexBytes"]))
        require(hashlib.sha256(index).hexdigest() == release["indexSha256"], "indexHashMismatch")
        write_file(ROOT_DIR / "evidence" / "Packages.xz", index)
        record = package_record(index, args.candidate_version)
        archive_url = BASE + record["Filename"]
        archive = fetch(archive_url, MAX_ARCHIVE, budget, int(record["Size"]))
        require(hashlib.sha256(archive).hexdigest() == record["SHA256"], "archiveHashMismatch")
        write_file(ARCHIVE_PATH, archive)
        PHASE = "archiveReview"
        controls = audit_tar(command_bytes(["/usr/bin/dpkg-deb", "--ctrl-tarfile", str(ARCHIVE_PATH)], 2 * MAX_ARCHIVE), True)
        payload = audit_tar(command_bytes(["/usr/bin/dpkg-deb", "--fsys-tarfile", str(ARCHIVE_PATH)], 8 * MAX_ARCHIVE), False)
        review_controls(controls, payload, args.candidate_version)
        trigger_state(list(payload) + installed_paths())
        packages = controls["control"].rstrip() + ("\nFilename: archive.deb\nSize: " + str(len(archive)) + "\nSHA256: " + record["SHA256"] + "\n\n").encode()
        write_file(ROOT_DIR / "repository" / "Packages", packages)
        write_file(SOURCE_PATH, ("deb [trusted=yes] file:" + str(ROOT_DIR / "repository") + " ./\n").encode())
        iso = lambda value: value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        profile = {"protocol": 1, "profile": "ubuntu-noble-distro-info-data-v1", "package": PACKAGE, "architecture": "all",
                   "installedVersion": version, "candidateVersion": args.candidate_version, "preparedAt": iso(now), "expiresAt": iso(release["expiresAt"]),
                   "archive": {"file": "archive.deb", "sha256": record["SHA256"], "bytes": len(archive)},
                   "provenance": {"origin": "Ubuntu", "suite": "noble-updates", "codename": "noble", "component": "main", "archiveUrl": archive_url,
                                  "inReleaseSha256": hashlib.sha256(inrelease).hexdigest(), "packagesIndexSha256": release["indexSha256"],
                                  "keyringSha256": keyring_hash, "signerFingerprint": release["signerFingerprint"],
                                  "releaseDate": iso(release["releaseDate"]), "validUntil": iso(release["validUntil"]) if release["validUntil"] else None},
                   "payload": {path: hashlib.sha256(content).hexdigest() for path, content in sorted(payload.items())},
                   "controls": {name: hashlib.sha256(content).hexdigest() for name, content in controls.items()}, "installedControls": old_controls,
                   "aptHooksSha256": args.expected_hooks_sha256, "repositorySha256": hashlib.sha256(packages).hexdigest()}
        validate_policy(profile)
        qualify_and_publish(host, profile, ROOT_DIR, PROFILE_PATH, SOURCE_PATH)
        return {"ok": True, "packageInstalled": False, "profile": profile["profile"], "profileSha256": digest(profile),
                "installedVersion": version, "candidateVersion": args.candidate_version, "downloadedBytes": MAX_NETWORK - budget.remaining,
                "archiveSha256": record["SHA256"], "expiresAt": profile["expiresAt"],
                "aptHooks": "Reviewed hooks suppressed only in the preparation/runtime process; host configuration unchanged."}


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    for name in ("machine-id", "provision-id", "installed-version", "candidate-version", "expected-hooks-sha256"):
        parser.add_argument("--" + name)
    args = parser.parse_args(arguments)
    if not args.apply:
        print(json.dumps({"kind": "SshbayUbuntuPackagePreparation", "executionPerformed": False, "package": PACKAGE,
                          "guest": "SSHBay-SSH-Test", "profileRoot": PROFILE_ROOT.as_posix(), "metadataUrl": RELEASE_URL,
                          "downloadLimitBytes": MAX_NETWORK, "archiveLimitBytes": MAX_ARCHIVE,
                          "scope": "Authenticate and prepare one data-only Ubuntu update; no package installation or global source/index changes."}))
        return 0
    try:
        print(json.dumps(apply(args)))
        return 0
    except Exception as error:
        print(json.dumps({"ok": False, "phase": PHASE, "code": getattr(error, "code", type(error).__name__),
                          "detail": "Preparation is not active unless profile.json was published. Retain staging for inspection; do not rerun fresh preparation."}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
