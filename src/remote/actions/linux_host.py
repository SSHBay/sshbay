"""Fixed Linux boundaries; no client-provided executable, path or environment."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import queue
import signal
import stat
import subprocess
import threading
import time

from contract import CODE, ROOT, SERVICE, SOURCE_LIST, PACKAGE, UBUNTU_PACKAGE, Rejected, digest, read_json, require

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LANG": "C", "LC_ALL": "C",
       "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "l"}


def root_path(path: Path, directory: bool = False) -> Path:
    path = Path(path)
    require(path.is_absolute(), "unsafePath")
    for parent in reversed((path, *path.parents)):
        info = parent.lstat()
        require(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0,
                "unsafePath")
    require(path.is_dir() if directory else path.is_file(), "unsafePath")
    return path


def safe_bytes(path: Path, limit: int = 65536) -> bytes:
    root_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "fileTooLarge")
    return data


def file_hash(path: Path, limit: int = 2097152) -> str:
    return hashlib.sha256(safe_bytes(path, limit)).hexdigest()


def run(arguments: list[str], timeout: float = 15, output_limit: int = 65536) -> str:
    """Bound combined pipe output while keeping both pipes drained."""
    require(bool(arguments) and os.path.isabs(arguments[0]), "invalidExecutable")
    process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=ENV, start_new_session=os.name == "posix")
    packets: queue.Queue = queue.Queue(maxsize=8)
    stopped = threading.Event()

    def reader(stream, label):
        try:
            while not stopped.is_set():
                block = stream.read(2048)
                while not stopped.is_set():
                    try:
                        packets.put((label, block), timeout=0.05)
                        break
                    except queue.Full:
                        pass
                if not block:
                    break
        finally:
            stream.close()

    workers = [threading.Thread(target=reader, args=(process.stdout, 1), daemon=True),
               threading.Thread(target=reader, args=(process.stderr, 2), daemon=True)]
    for worker in workers:
        worker.start()
    deadline, total, ended = time.monotonic() + timeout, 0, 0
    output = bytearray()
    completed = False
    try:
        while ended < 2:
            require(time.monotonic() < deadline, "commandTimeout")
            try:
                label, data = packets.get(timeout=min(0.05, max(0.001, deadline - time.monotonic())))
            except queue.Empty:
                continue
            if not data:
                ended += 1
                continue
            total += len(data)
            require(total <= output_limit, "commandOutputLimit")
            if label == 1:
                output.extend(data)
        require(process.wait(timeout=max(0.001, deadline - time.monotonic())) == 0, "commandFailed")
        result = output.decode("utf-8", errors="strict")
        completed = True
        return result
    except (subprocess.TimeoutExpired, UnicodeError) as error:
        raise Rejected("commandFailed") from error
    finally:
        stopped.set()
        if not completed:
            if os.name == "posix":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            elif process.poll() is None:
                process.kill()
        process.wait()
        for worker in workers:
            worker.join(timeout=1)


class LinuxHost:
    def __init__(self):
        require(os.name == "posix" and os.geteuid() == 0, "rootRequired")
        self.policy = read_json(safe_bytes(Path("/etc/sshbay-actions.json")))
        require(set(self.policy) == {"protocol", "machineId", "provisionId", "serviceSha256", "archives"},
                "invalidPolicy")
        require(type(self.policy["protocol"]) is int and self.policy["protocol"] == 1, "invalidPolicy")
        self.machine = safe_bytes(Path("/etc/machine-id"), 64).decode().strip()
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        require(self.machine == self.policy["machineId"], "machineMismatch")
        marker = safe_bytes(Path("/etc/sshbay-ssh-test"), 64).decode().strip()
        ready = safe_bytes(Path("/etc/sshbay-ssh-test-ready"), 64).decode().strip()
        require(marker == ready == self.policy["provisionId"] and len(marker) == 32, "testTargetRequired")
        root_path(Path(ROOT), True)
        root_path(Path(ROOT) / "state", True)
        root_path(Path(CODE), True)
        modules = sorted(Path(CODE).glob("*.py"))
        require(bool(modules), "helperUnavailable")
        self.policy_hash = digest({"policy": self.policy,
                                   "code": {p.name: file_hash(p) for p in modules}})
        for suffix in ("", "-journal", "-wal", "-shm"):
            candidate = Path(ROOT) / "state" / ("journal.sqlite3" + suffix)
            if candidate.exists() or candidate.is_symlink():
                root_path(candidate)

    @contextmanager
    def exclusive(self, wait_seconds: float = 0):
        import fcntl
        path = Path(ROOT) / "state" / "helper.lock"
        root_path(path)
        descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        try:
            deadline = time.monotonic() + wait_seconds
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as error:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise Rejected("hostBusy") from error
                    time.sleep(min(0.05, remaining))
            yield
        finally:
            os.close(descriptor)

    def inspect(self, kind, targets):
        from apt_backend import AptBackend
        if kind == "serviceRestart":
            return self.unit()
        if kind == "packageUpdate" and targets == [UBUNTU_PACKAGE]:
            return self._ubuntu_backend().inspect()
        return AptBackend(self).inspect(kind)

    def _ubuntu_backend(self):
        from ubuntu_backend import UbuntuBackend
        # libapt also caches lazily created compressor configuration outside its
        # config tree. Preserve one complete instance across review and commit.
        if not hasattr(self, "_ubuntu_adapter"):
            self._ubuntu_adapter = UbuntuBackend(self)
        return self._ubuntu_adapter

    def unit(self):
        path = Path("/etc/systemd/system") / SERVICE
        sha = file_hash(path)
        require(sha == self.policy["serviceSha256"], "unitPolicyChanged")
        properties = "Id,LoadState,ActiveState,SubState,InvocationID,MainPID,FragmentPath,DropInPaths,User,NeedDaemonReload"
        output = run(["/usr/bin/systemctl", "show", SERVICE, "--no-pager", "--property=" + properties])
        values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        require(values.get("Id") == SERVICE and values.get("FragmentPath") == str(path)
                and values.get("DropInPaths") == "" and values.get("User") == "vpsreader"
                and values.get("NeedDaemonReload") == "no", "unitPolicyChanged")
        require(values.get("LoadState") == "loaded" and values.get("ActiveState") == "active"
                and values.get("SubState") == "running" and int(values.get("MainPID", "0")) > 1,
                "unitNotRunning")
        require(len(values.get("InvocationID", "")) == 32, "unitIdentityUnavailable")
        return {"unitSha256": sha, "invocationId": values["InvocationID"], "mainPid": values["MainPID"]}

    def perform(self, manifest):
        from apt_backend import AptBackend
        if manifest["kind"] == "serviceRestart":
            require(self.unit() == manifest["baseline"], "evidenceChanged")
            run(["/usr/bin/systemctl", "restart", SERVICE], timeout=30)
            for _ in range(3):
                observed = self.unit()
                require(observed["invocationId"] != manifest["baseline"]["invocationId"], "verificationFailed")
                time.sleep(0.2)
        else:
            if manifest["targets"] == [UBUNTU_PACKAGE]:
                self._ubuntu_backend().perform(manifest)
            else:
                AptBackend(self).perform(manifest)

    def launch(self, operation_id):
        from contract import operation_id as validate_id
        validate_id(operation_id)
        run(["/usr/bin/systemd-run", "--quiet", "--collect", "--unit=sshbay-action-" + operation_id,
             "--property=Type=exec", "--property=RuntimeMaxSec=120", "--property=KillMode=control-group",
             "--property=PrivateNetwork=yes", "--property=PrivateTmp=yes", "--property=UMask=0077",
             "/usr/bin/python3", "-I", CODE + "/main.py", "--worker", operation_id], timeout=15)

    def job_active(self, operation_id):
        from contract import operation_id as validate_id
        validate_id(operation_id)
        try:
            state = run(["/usr/bin/systemctl", "show", "sshbay-action-" + operation_id + ".service",
                         "--property=ActiveState", "--value"], timeout=5).strip()
            return state in ("activating", "active", "deactivating", "reloading")
        except Rejected:
            return None
