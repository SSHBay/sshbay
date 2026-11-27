"""Read-only fixed guest HTTP profile. No destinations or commands from input."""

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

PROFILE = "sshbay-checks-test-v1"
POLICY = Path("/etc/sshbay-checks.json")
CODE = Path("/usr/local/lib/sshbay-checks/probe.py")
UNIT = Path("/etc/systemd/system/sshbay-checks-http.service")
READY = Path("/etc/sshbay-ssh-test-ready")
MAX_BODY = 16384


def require(condition):
    if not condition:
        raise ValueError("unqualified check profile")


def root_info(path):
    path = Path(path)
    require(path.is_absolute())
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    return info


def safe_bytes(path, limit):
    root_info(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 and info.st_size <= limit)
        content = source.read(limit + 1)
    require(len(content) <= limit)
    return content


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def ready_metadata(info):
    return {"device": info.st_dev, "inode": info.st_ino, "ctimeNs": info.st_ctime_ns,
            "bytes": info.st_size, "mode": stat.S_IMODE(info.st_mode)}


def validate_policy(policy, identity):
    require(type(policy) is dict and set(policy) == {"protocol", "profile", "machineId", "provisionId", "account", "distro",
            "origin", "path", "service", "serviceSha256", "probeSha256", "readyMarker"})
    require(policy["protocol"] == 1 and type(policy["protocol"]) is int and policy["profile"] == PROFILE)
    require(policy["origin"] == "http://127.0.0.1:40223" and policy["path"] == "/health"
            and policy["service"] == "sshbay-checks-http.service" and policy["account"] == "vpsreader")
    for name in ("machineId", "provisionId"):
        require(type(policy[name]) is str and re.fullmatch("[a-f0-9]{32}", policy[name]) is not None
                and policy[name] == identity[name])
    require(identity["readyProvisionId"] == policy["provisionId"] and identity["account"] == policy["account"]
            and identity["distro"] == policy["distro"] == "SSHBay-SSH-Test")
    for name in ("serviceSha256", "probeSha256"):
        require(type(policy[name]) is str and re.fullmatch("[a-f0-9]{64}", policy[name]) is not None)
    metadata = policy["readyMarker"]
    require(type(metadata) is dict and set(metadata) == {"device", "inode", "ctimeNs", "bytes", "mode"}
            and all(type(value) is int and value >= 0 for value in metadata.values())
            and metadata["bytes"] == 33 and metadata["mode"] == 0o600)


def load_policy():
    import pwd
    policy = json.loads(safe_bytes(POLICY, 4096), object_pairs_hook=unique_object)
    ready = root_info(READY)
    require(ready_metadata(ready) == policy.get("readyMarker"))
    identity = {"machineId": safe_bytes(Path("/etc/machine-id"), 128).decode().strip(),
                "provisionId": safe_bytes(Path("/etc/sshbay-ssh-test"), 128).decode().strip(),
                # The root installer attested both markers; the private ready file remains unreadable.
                "readyProvisionId": policy["provisionId"], "account": pwd.getpwuid(os.geteuid()).pw_name,
                "distro": policy["distro"]}
    validate_policy(policy, identity)
    require(hashlib.sha256(safe_bytes(CODE, 32768)).hexdigest() == policy["probeSha256"]
            and hashlib.sha256(safe_bytes(UNIT, 8192)).hexdigest() == policy["serviceSha256"])
    props = service_properties(policy["service"])
    require(props.get("ActiveState") == "active" and props.get("SubState") == "running"
            and props.get("User") == "vpsreader" and props.get("FragmentPath") == str(UNIT)
            and props.get("DropInPaths") == "" and props.get("NeedDaemonReload") == "no"
            and props.get("MainPID", "").isdigit() and int(props["MainPID"]) > 1)
    return policy, identity


def service_properties(service):
    require(service == "sshbay-checks-http.service")
    process = subprocess.Popen(["/usr/bin/systemctl", "show", service,
        "--property=ActiveState,SubState,MainPID,User,FragmentPath,DropInPaths,NeedDaemonReload"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    try:
        with deadline(2):
            output = process.stdout.read(8193)
            require(len(output) <= 8192)
            require(process.wait(timeout=2) == 0)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=2)
        process.stdout.close()
    return unique_object(line.split("=", 1) for line in output.decode("utf-8").splitlines() if "=" in line)


def validate_request(request):
    require(type(request) is dict and set(request) == {"machineId", "expectedStatus", "expectedBody", "timeoutMs"})
    require(type(request["machineId"]) is str and re.fullmatch("[a-f0-9]{32}", request["machineId"]) is not None)
    require(type(request["expectedStatus"]) is int and 200 <= request["expectedStatus"] <= 299)
    require(type(request["timeoutMs"]) is int and 100 <= request["timeoutMs"] <= 5000)
    value = request["expectedBody"]
    require(value is None or type(value) is str and 1 <= len(value) <= 128
            and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value))


@contextmanager
def deadline(seconds):
    # The installed helper runs in its own Linux process, so this bounds slow-drip responses too.
    if os.name != "posix":
        yield
        return
    def expired(_signum, _frame):
        raise TimeoutError()
    old = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def run_probe(request):
    validate_request(request)
    policy, identity = load_policy()
    require(request["machineId"] == identity["machineId"])
    started = time.monotonic()
    result = {"protocol": 1, "profile": PROFILE, "machineId": identity["machineId"],
              "provisionId": identity["provisionId"], "readyProvisionId": identity["readyProvisionId"],
              "account": identity["account"], "outcome": "unavailable", "statusCode": None}
    connection = http.client.HTTPConnection("127.0.0.1", 40223, timeout=request["timeoutMs"] / 1000)
    try:
        with deadline(request["timeoutMs"] / 1000):
            connection.request("GET", "/health", headers={"Accept": "text/plain", "Connection": "close"})
            response = connection.getresponse()
            result["statusCode"] = response.status
            if response.status != request["expectedStatus"] or 300 <= response.status < 400:
                result["outcome"] = "failed"
            else:
                content = response.read(MAX_BODY + 1)
                body = content.decode("utf-8", errors="strict")
                result["outcome"] = "passed" if len(content) <= MAX_BODY and (request["expectedBody"] is None
                    or request["expectedBody"] in body) else "failed"
    except TimeoutError:
        result["outcome"] = "timeout"
    except UnicodeError:
        result["outcome"] = "failed"
    except (OSError, http.client.HTTPException):
        result["outcome"] = "unavailable"
    finally:
        connection.close()
    result["durationMs"] = min(8000, max(0, int((time.monotonic() - started) * 1000)))
    result["observedAt"] = datetime.now(timezone.utc).isoformat()
    return result


def main():
    require(len(sys.argv) == 2 and len(sys.argv[1]) <= 4096)
    raw = base64.b64decode(sys.argv[1], validate=True)
    require(len(raw) <= 2048)
    request = json.loads(raw, object_pairs_hook=unique_object)
    print(json.dumps(run_probe(request), separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # No raw paths, response content or exception text cross the SSH boundary.
        raise SystemExit(1)
