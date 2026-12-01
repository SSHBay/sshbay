"""Root-owned production policy and transaction validation for Ubuntu hosts."""

import re
from urllib.parse import urlsplit

from contract import Rejected, require

PRODUCTION_POLICY = "/etc/sshbay-actions/policy.json"
MAX_SERVICES = 64
MAX_PACKAGES_LIMIT = 20
MAX_LOCAL_PROBES = 16

FORBIDDEN_SERVICES = frozenset({
    "ssh.service", "sshd.service", "tailscaled.service",
    "NetworkManager.service", "systemd-networkd.service", "systemd-resolved.service",
    "systemd-journald.service", "systemd-logind.service", "systemd-udevd.service",
    "dbus.service", "polkit.service", "containerd.service",
})
FORBIDDEN_SERVICES_LOWER = frozenset(item.lower() for item in FORBIDDEN_SERVICES)

_UNIT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._@-]{0,127}\.service\Z")
_PKG_RE = re.compile(r"\A[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9][a-z0-9-]{0,31})?\Z")
_VER_RE = re.compile(r"\A[0-9][A-Za-z0-9.+:~-]{0,127}\Z")


def valid_unit_name(name: str) -> bool:
    return (isinstance(name, str) and _UNIT_RE.fullmatch(name) is not None
            and ".." not in name and name.lower() not in FORBIDDEN_SERVICES_LOWER)


def valid_local_probe_url(url: str) -> bool:
    if not isinstance(url, str) or not (10 <= len(url) <= 256):
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return (
        parsed.scheme in ("http", "https")
        and parsed.hostname in ("127.0.0.1", "localhost")
        and parsed.port is not None
        and 1 <= parsed.port <= 65535
        and parsed.username is None
        and parsed.password is None
        and parsed.fragment == ""
    )


def valid_package_name(name: str) -> bool:
    return isinstance(name, str) and _PKG_RE.fullmatch(name) is not None


def valid_version(value: str) -> bool:
    return isinstance(value, str) and _VER_RE.fullmatch(value) is not None


def validate_production_policy(policy: dict, machine_id: str) -> dict:
    require(isinstance(policy, dict), "invalidPolicy")
    required_keys = {"protocol", "mode", "machineId", "allowedServices", "apt"}
    require(required_keys <= set(policy) and set(policy) <= (required_keys | {"localProbes", "sshd"}), "invalidPolicy")
    require(type(policy["protocol"]) is int and policy["protocol"] == 1, "invalidPolicy")
    require(policy["mode"] == "production", "invalidPolicy")
    require(policy["machineId"] == machine_id and re.fullmatch("[0-9a-f]{32}", machine_id) is not None,
            "machineMismatch")

    services = policy["allowedServices"]
    require(type(services) is list and len(services) <= MAX_SERVICES, "invalidPolicy")
    seen_services: set[str] = set()
    for unit in services:
        require(valid_unit_name(unit) and unit not in seen_services, "invalidPolicy")
        seen_services.add(unit)

    apt = policy["apt"]
    require(type(apt) is dict and set(apt) == {
        "allowRefresh", "allowPackageUpdate", "maxPackagesPerOperation",
        "allowRemovals", "allowDowngrades", "allowHeld",
    }, "invalidPolicy")
    require(type(apt["allowRefresh"]) is bool and type(apt["allowPackageUpdate"]) is bool, "invalidPolicy")
    require(type(apt["maxPackagesPerOperation"]) is int
            and 1 <= apt["maxPackagesPerOperation"] <= MAX_PACKAGES_LIMIT, "invalidPolicy")
    require(apt["allowRemovals"] is False and apt["allowDowngrades"] is False and apt["allowHeld"] is False,
            "invalidPolicy")
    if "localProbes" in policy:
        probes = policy["localProbes"]
        require(type(probes) is list and len(probes) <= MAX_LOCAL_PROBES, "invalidPolicy")
        seen_probes: set[str] = set()
        for url in probes:
            require(valid_local_probe_url(url) and url not in seen_probes, "invalidPolicy")
            seen_probes.add(url)
    if "sshd" in policy:
        sshd_pol = policy["sshd"]
        require(type(sshd_pol) is dict and set(sshd_pol) == {"allowPqKexDropIn"}, "invalidPolicy")
        require(type(sshd_pol["allowPqKexDropIn"]) is bool, "invalidPolicy")
    return policy


def valid_production_targets(kind: str, targets: list) -> bool:
    if type(targets) is not list:
        return False
    if kind == "aptRefresh":
        return len(targets) == 0
    if kind == "configureSshdPqKex":
        return len(targets) == 0
    if kind == "serviceRestart":
        return len(targets) == 1 and valid_unit_name(targets[0])
    if kind == "packageUpdate":
        return (1 <= len(targets) <= MAX_PACKAGES_LIMIT
                and len(set(targets)) == len(targets)
                and all(valid_package_name(item) for item in targets))
    return False


def validate_production_transaction(rows: list[dict], requested: list[str], apt_policy: dict) -> list[dict]:
    require(apt_policy.get("allowPackageUpdate") is True, "unqualifiedTransaction")
    limit = apt_policy["maxPackagesPerOperation"]
    require(1 <= len(rows) <= limit, "unqualifiedTransaction")
    by_name: dict[str, dict] = {}
    for row in rows:
        require(isinstance(row, dict) and set(row) == {
            "name", "installedVersion", "candidateVersion", "held", "effect",
        }, "unqualifiedTransaction")
        name = row["name"]
        require(valid_package_name(name) and name not in by_name, "unqualifiedTransaction")
        require(row["held"] is False, "heldPackage")
        effect = row["effect"]
        require(effect in ("upgrade", "add"), "unqualifiedTransaction")
        require(valid_version(row["candidateVersion"]), "unqualifiedTransaction")
        if effect == "upgrade":
            require(valid_version(row["installedVersion"])
                    and row["installedVersion"] != row["candidateVersion"], "noEligibleUpdate")
        else:
            require(row["installedVersion"] is None, "unqualifiedTransaction")
        by_name[name] = row

    for target in requested:
        require(target in by_name and by_name[target]["effect"] == "upgrade", "noEligibleUpdate")
    return sorted(rows, key=lambda item: item["name"])
