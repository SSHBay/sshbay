"""Root-published, expiring provenance for one data-only Ubuntu package."""

from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
import re
import stat

from contract import Rejected, digest, expiry, read_json, require
from linux_host import file_hash, root_path, run, safe_bytes

PACKAGE = "distro-info-data"
PROFILE = "ubuntu-noble-distro-info-data-v1"
ROOT_DIR = Path("/var/lib/sshbay-actions/ubuntu-noble-distro-info-data")
PROFILE_PATH = ROOT_DIR / "profile.json"
SOURCE_PATH = ROOT_DIR / "sources.list"
LISTS_DIR = ROOT_DIR / "lists"
ARCHIVE_PATH = ROOT_DIR / "repository" / "archive.deb"
HOOK_KEYS = ("DPkg::Pre-Invoke", "DPkg::Post-Invoke", "DPkg::Pre-Install-Pkgs",
             "APT::Update::Pre-Invoke", "APT::Update::Post-Invoke", "APT::Update::Post-Invoke-Success")
FORBIDDEN_CONTROLS = ("preinst", "postinst", "prerm", "postrm", "conffiles", "triggers", "config", "templates")
PREFIXES = ("/usr/share/distro-info/", "/usr/share/doc/distro-info-data/")
STRUCTURAL_PATHS = {"/.", "/usr", "/usr/share", "/usr/share/doc", "/usr/share/distro-info",
                    "/usr/share/doc/distro-info-data"}


def fields(value: dict, expected: set[str]) -> None:
    require(type(value) is dict and set(value) == expected, "invalidUbuntuPolicy")


def sha256(value: str) -> None:
    require(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) is not None,
            "invalidUbuntuPolicy")


def utc(value: str) -> datetime:
    result = expiry(value)
    require(result.utcoffset() == timedelta(0), "invalidUbuntuPolicy")
    return result


def validate_payload_path(value: str) -> None:
    require(isinstance(value, str) and len(value) <= 256 and any(value.startswith(p) for p in PREFIXES)
            and str(PurePosixPath(value)) == value and ".." not in PurePosixPath(value).parts
            and not value.endswith("/") and not any(c in value for c in "\x00\r\n\\"), "unsafePayloadPath")


def validate_policy(value: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    fields(value, {"protocol", "profile", "package", "architecture", "installedVersion", "candidateVersion",
                   "preparedAt", "expiresAt", "archive", "provenance", "payload", "controls",
                   "installedControls", "aptHooksSha256", "repositorySha256"})
    require(type(value["protocol"]) is int and value["protocol"] == 1 and value["profile"] == PROFILE
            and value["package"] == PACKAGE and value["architecture"] == "all", "invalidUbuntuPolicy")
    for key in ("installedVersion", "candidateVersion"):
        require(isinstance(value[key], str) and re.fullmatch(r"[0-9][A-Za-z0-9.+:~\-]{0,127}", value[key])
                is not None, "invalidUbuntuPolicy")
    require(value["installedVersion"] != value["candidateVersion"], "invalidUbuntuPolicy")
    archive, provenance = value["archive"], value["provenance"]
    fields(archive, {"file", "sha256", "bytes"})
    require(archive["file"] == "archive.deb" and type(archive["bytes"]) is int
            and 0 < archive["bytes"] <= 1048576, "invalidUbuntuPolicy")
    sha256(archive["sha256"])
    fields(provenance, {"origin", "suite", "codename", "component", "archiveUrl", "inReleaseSha256",
                        "packagesIndexSha256", "keyringSha256", "signerFingerprint", "releaseDate", "validUntil"})
    url = ("https://archive.ubuntu.com/ubuntu/pool/main/d/distro-info-data/distro-info-data_"
           + value["candidateVersion"] + "_all.deb")
    require(provenance["origin"] == "Ubuntu" and provenance["suite"] in ("noble-updates", "noble-security")
            and provenance["codename"] == "noble" and provenance["component"] == "main"
            and provenance["archiveUrl"] == url, "invalidUbuntuProvenance")
    require(isinstance(provenance["signerFingerprint"], str) and
            re.fullmatch(r"(?:[A-F0-9]{40}|[A-F0-9]{64})", provenance["signerFingerprint"]) is not None,
            "invalidUbuntuProvenance")
    for key in ("inReleaseSha256", "packagesIndexSha256", "keyringSha256"):
        sha256(provenance[key])
    prepared, expires, released = utc(value["preparedAt"]), utc(value["expiresAt"]), utc(provenance["releaseDate"])
    require(prepared <= now + timedelta(minutes=5) and released <= now + timedelta(minutes=5)
            and now < expires <= prepared + timedelta(hours=24)
            and expires <= released + timedelta(days=7) and prepared < expires, "ubuntuProfileExpired")
    if provenance["validUntil"] is not None:
        require(expires <= utc(provenance["validUntil"]), "ubuntuProfileExpired")
    require(type(value["payload"]) is dict and 0 < len(value["payload"]) <= 32, "invalidUbuntuPolicy")
    for path, checksum in value["payload"].items():
        validate_payload_path(path)
        sha256(checksum)
    for key, allowed, required in (("controls", {"control", "md5sums"}, {"control", "md5sums"}),
                                   ("installedControls", {PACKAGE + ".list", PACKAGE + ".md5sums"},
                                    {PACKAGE + ".list", PACKAGE + ".md5sums"})):
        values = value[key]
        require(type(values) is dict and required <= set(values) <= allowed, "unqualifiedPackageScripts")
        for checksum in values.values():
            sha256(checksum)
    sha256(value["aptHooksSha256"])
    sha256(value["repositorySha256"])
    return value


def load_policy() -> dict:
    try:
        return validate_policy(read_json(safe_bytes(PROFILE_PATH, 16384)))
    except FileNotFoundError as error:
        raise Rejected("ubuntuProfileUnavailable") from error


def installed_controls() -> dict[str, str]:
    paths = sorted(Path("/var/lib/dpkg/info").glob(PACKAGE + ".*"))
    require({path.name for path in paths} == {PACKAGE + ".list", PACKAGE + ".md5sums"},
            "unqualifiedPackageScripts")
    return {path.name: file_hash(path) for path in paths}


def installed_paths() -> list[str]:
    text = safe_bytes(Path("/var/lib/dpkg/info") / (PACKAGE + ".list"), 16384).decode("utf-8")
    paths = text.splitlines()
    require(0 < len(paths) <= 64 and len(set(paths)) == len(paths), "unsafePayloadPath")
    for path in paths:
        if path not in STRUCTURAL_PATHS:
            validate_payload_path(path)
    return paths


def verify_platform() -> None:
    data = safe_bytes(Path("/usr/lib/os-release"), 16384).decode("utf-8")
    values = dict(line.split("=", 1) for line in data.splitlines() if "=" in line and not line.startswith("#"))
    require(values.get("ID", "").strip('"') == "ubuntu"
            and values.get("VERSION_CODENAME", "").strip('"') == "noble"
            and run(["/usr/bin/dpkg", "--print-architecture"], timeout=5).strip() == "amd64", "unqualifiedPlatform")


def archive_cache_state() -> dict[str, int]:
    import pwd
    directory = ROOT_DIR / "cache" / "archives"
    root_path(directory, True)
    owner = pwd.getpwnam("_apt").pw_uid
    info = (directory / "partial").lstat()
    # Only this fixed mutable leaf belongs to _apt. No protected artifact or
    # parent is exempted from root_path, and links are never followed here.
    require(owner > 0 and stat.S_ISDIR(info.st_mode) and info.st_uid == owner and info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == 0o700, "unsafeArchiveCache")
    return {"uid": owner, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}


def validate_file_triggers(text: str, paths: list[str]) -> None:
    for line in text.splitlines():
        if not line:
            continue
        parts = line.split()
        require(len(parts) >= 2 and parts[0].startswith("/") and ".." not in PurePosixPath(parts[0]).parts,
                "invalidTriggerState")
        trigger = parts[0].rstrip("/")
        require(not any(path == trigger or path.startswith(trigger + "/") for path in paths),
                "unqualifiedFileTrigger")


def trigger_state(payload_paths: list[str] | dict[str, str]) -> str:
    registry = Path("/var/lib/dpkg/triggers/File")
    data = safe_bytes(registry, 65536)
    validate_file_triggers(data.decode("utf-8"), list(payload_paths))
    pending = safe_bytes(Path("/var/lib/dpkg/triggers/Unincorp"), 65536)
    require(not pending.strip(), "pendingTriggers")
    return digest({"fileSha256": file_hash(registry), "unincorporated": ""})


def read_apt_hooks() -> dict[str, list[str]]:
    # A fresh interpreter observes unmodified host config, even when a previous
    # backend instance has already cleared the current process's hook lists.
    script = ("import apt_pkg,json;apt_pkg.init_config();keys=" + repr(HOOK_KEYS)
              + ";print(json.dumps({k:apt_pkg.config.value_list(k) for k in keys}))")
    values = read_json(run(["/usr/bin/python3", "-I", "-c", script], timeout=5,
                          output_limit=16384).encode("utf-8"))
    fields(values, set(HOOK_KEYS))
    require(all(type(items) is list and len(items) <= 32
                and all(isinstance(item, str) and len(item) <= 4096 for item in items)
                for items in values.values()), "invalidAptHooks")
    return values


def verify_artifacts(policy: dict) -> None:
    expected = "deb [trusted=yes] file:" + str(ROOT_DIR) + "/repository ./\n"
    require(safe_bytes(SOURCE_PATH, 1024).decode("utf-8") == expected, "repositoryPolicyChanged")
    archive = safe_bytes(ARCHIVE_PATH, 1048576)
    require(len(archive) == policy["archive"]["bytes"] and file_hash(ARCHIVE_PATH) == policy["archive"]["sha256"],
            "archivePolicyChanged")
    paths = ((ROOT_DIR / "repository" / "Packages", policy["repositorySha256"], 65536),
             (ROOT_DIR / "evidence" / "InRelease", policy["provenance"]["inReleaseSha256"], 1048576),
             (ROOT_DIR / "evidence" / "Packages.xz", policy["provenance"]["packagesIndexSha256"], 33554432),
             (Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg"), policy["provenance"]["keyringSha256"], 1048576))
    for path, checksum, limit in paths:
        require(file_hash(path, limit) == checksum, "ubuntuProvenanceChanged")
