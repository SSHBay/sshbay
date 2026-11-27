"""Root-console-only additive setup for the fixed isolated HTTP qualification profile."""

import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import threading

ROOT = Path("/usr/local/lib/sshbay-checks")
STATE = Path("/var/lib/sshbay-checks")
POLICY = Path("/etc/sshbay-checks.json")
UNIT = Path("/etc/systemd/system/sshbay-checks-http.service")
UNIT_TEXT = """[Unit]
Description=SSHBay disposable HTTP health qualification
After=network.target
[Service]
Type=simple
User=vpsreader
ExecStart=/usr/bin/python3 -I /usr/local/lib/sshbay-checks/fixture_http.py
Restart=no
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
"""


def require(value):
    if not value:
        raise ValueError("checks preparation scope mismatch")


def root_path(path, directory=False):
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    info = path.lstat()
    require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and info.st_uid == 0 and not info.st_mode & 0o022)
    return info


def read(path, limit=32768):
    root_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 and info.st_size <= limit)
        content = source.read(limit + 1)
    require(len(content) <= limit)
    return content


def create(path, content, mode=0o644):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())
        os.fchmod(output.fileno(), mode)


def unit_state():
    process = subprocess.Popen(["/usr/bin/systemctl", "show", UNIT.name, "--no-pager",
        "--property=LoadState,FragmentPath,DropInPaths,Names"], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    timeout = threading.Timer(3, process.kill)
    timeout.daemon = True
    timeout.start()
    try:
        output = process.stdout.read(8193)
        require(len(output) <= 8192 and process.wait(timeout=1) == 0)
        return dict(line.split("=", 1) for line in output.decode().splitlines() if "=" in line)
    finally:
        timeout.cancel()
        if process.poll() is None:
            process.kill()
        process.wait(timeout=2)
        process.stdout.close()


def require_new_unit():
    locations = ("/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
        "/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached",
        "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator",
        "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/generator.late")
    names = (UNIT.name, UNIT.name + ".d", "sshbay-checks-.service.d", "sshbay-.service.d",
             "vps-.service.d", "service.d")
    for location in locations:
        for name in names:
            path = Path(location) / name
            require(not path.exists() and not path.is_symlink())
    properties = unit_state()
    require(properties.get("LoadState") == "not-found" and properties.get("FragmentPath") == ""
            and properties.get("DropInPaths") == "" and properties.get("Names") == UNIT.name)


def main():
    require(os.geteuid() == 0 and os.environ.get("WSL_DISTRO_NAME") == "SSHBay-SSH-Test"
            and not os.environ.get("SSH_CONNECTION") and not os.environ.get("SSH_CLIENT"))
    require(len(sys.argv) == 2 and re.fullmatch("[a-f0-9]{32}", sys.argv[1]) is not None)
    identifier = sys.argv[1]
    require(read(Path("/etc/sshbay-ssh-test"), 128).decode().strip() == identifier)
    ready_path = Path("/etc/sshbay-ssh-test-ready")
    require(read(ready_path, 128).decode().strip() == identifier)
    ready = root_path(ready_path)
    require(stat.S_IMODE(ready.st_mode) == 0o600 and ready.st_size == 33)
    machine = read(Path("/etc/machine-id"), 128).decode().strip()
    require(re.fullmatch("[a-f0-9]{32}", machine) is not None)
    require(pwd.getpwnam("vpsreader").pw_uid > 0)
    stage = Path(__file__).parent
    require(stage == Path("/root/sshbay-checks-install-" + identifier))
    root_path(stage, True)
    artifacts = {name: read(stage / name) for name in ("probe.py", "fixture_http.py")}
    for target in (ROOT, STATE, POLICY, UNIT):
        require(not target.exists() and not target.is_symlink())
        root_path(target.parent, True)
    require(not Path("/etc/systemd/system/multi-user.target.wants/sshbay-checks-http.service").is_symlink())
    require_new_unit()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 40223))
    with sqlite3.connect("file:/var/lib/sshbay-actions/state/journal.sqlite3?mode=ro", uri=True) as db:
        require(db.execute("SELECT count(*) FROM operations WHERE status IN ('accepted','running','unknown')").fetchone()[0] == 0)
    require(subprocess.check_output(["/usr/bin/systemctl", "list-units", "sshbay-action-*",
        "--state=active,activating,deactivating", "--no-legend", "--no-pager"], timeout=3).strip() == b"")
    original_paths = [Path("/etc/sshbay-actions.json"), Path("/etc/systemd/system/sshbay-qualification.service"), ready_path]
    original = {str(path): hashlib.sha256(read(path)).hexdigest() for path in original_paths}
    os.umask(0o077)
    ROOT.mkdir(mode=0o755); ROOT.chmod(0o755)
    STATE.mkdir(mode=0o755); STATE.chmod(0o755)
    for name, content in artifacts.items():
        create(ROOT / name, content)
    create(STATE / "response-mode", b"healthy\n")
    unit = UNIT_TEXT.encode()
    create(UNIT, unit)
    policy = {"protocol": 1, "profile": "sshbay-checks-test-v1", "machineId": machine, "distro": "SSHBay-SSH-Test",
              "provisionId": identifier, "account": "vpsreader", "origin": "http://127.0.0.1:40223", "path": "/health",
              "service": UNIT.name, "serviceSha256": hashlib.sha256(unit).hexdigest(),
              "probeSha256": hashlib.sha256(artifacts["probe.py"]).hexdigest(),
              "readyMarker": {"device": ready.st_dev, "inode": ready.st_ino, "ctimeNs": ready.st_ctime_ns,
                              "bytes": ready.st_size, "mode": stat.S_IMODE(ready.st_mode)}}
    create(POLICY, json.dumps(policy, separators=(",", ":")).encode())
    subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True, timeout=10)
    subprocess.run(["/usr/bin/systemctl", "enable", "--now", UNIT.name], check=True, timeout=10,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", UNIT.name], check=True, timeout=5)
    require({str(path): hashlib.sha256(read(path)).hexdigest() for path in original_paths} == original)
    require(root_path(ready_path).st_ctime_ns == ready.st_ctime_ns)
    print(json.dumps({"ok": True, "profile": policy["profile"], "machineId": machine,
                      "provisionId": identifier, "port": 40223, "existingActionPolicyAndServicePreserved": True}))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print(json.dumps({"ok": False, "detail": "Retain preparation artifacts and inspect; no automatic retry or cleanup."}))
        raise SystemExit(1)
