"""Root-owned production Linux host adapter for allowlisted systemd units and Ubuntu APT."""

from contextlib import contextmanager
import os
from pathlib import Path
import stat
import time

from contract import CODE, ROOT, DefiniteFailure, EffectNotStarted, Rejected, digest, read_json, require
from linux_host import file_hash, root_path, run, safe_bytes
from production_policy import PRODUCTION_POLICY, validate_production_policy


def verify_systemd_file(path: Path) -> str:
    """Verify a root-owned unit or drop-in file, tolerating Ubuntu's /lib -> /usr/lib merge."""
    path = Path(path)
    require(path.is_absolute(), "unsafePath")
    resolved = path.resolve(strict=True)
    if str(path).startswith("/etc/systemd/"):
        root_path(path)
        return file_hash(path)
    require(str(resolved).startswith(("/usr/lib/systemd/", "/lib/systemd/", "/etc/systemd/")), "unsafePath")
    root_path(resolved)
    return file_hash(resolved)


class ProductionHost:
    production = True

    def __init__(self):
        require(os.name == "posix" and os.geteuid() == 0, "rootRequired")
        isolated_policy = Path("/etc/sshbay-actions.json")
        require(not isolated_policy.exists() and not isolated_policy.is_symlink(), "invalidPolicy")
        raw_policy = read_json(safe_bytes(Path(PRODUCTION_POLICY)))
        self.machine = safe_bytes(Path("/etc/machine-id"), 64).decode().strip()
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.policy = validate_production_policy(raw_policy, self.machine)
        self.allowed_services = tuple(self.policy["allowedServices"])
        self.allowed_local_probes = tuple(self.policy.get("localProbes", []))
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

    def capabilities(self) -> dict:
        from sshd_kex import inspect_sshd_kex
        apt = self.policy["apt"]
        allow_sshd_pq = bool(self.policy.get("sshd", {}).get("allowPqKexDropIn", False))
        features = ["serviceRestart", "aptRefresh", "packageUpdate", "localProbe", "sshdKexReadOnly"]
        if allow_sshd_pq:
            features.append("configureSshdPqKex")
        return {
            "allowedServices": list(self.allowed_services),
            "aptRefresh": apt["allowRefresh"],
            "packageUpdate": apt["allowPackageUpdate"],
            "maxPackagesPerOperation": apt["maxPackagesPerOperation"],
            "policyHash": self.policy_hash,
            "capabilityVersion": 2,
            "features": features,
            "allowedLocalProbes": list(self.allowed_local_probes),
            "sshdPqKexDropIn": allow_sshd_pq,
            "sshdKex": inspect_sshd_kex(),
        }

    def local_probe(self, url: str) -> dict:
        import http.client
        import ssl
        from urllib.parse import urlsplit
        require(url in self.allowed_local_probes, "invalidRequest")
        parsed = urlsplit(url)
        require(parsed.hostname in ("127.0.0.1", "localhost") and parsed.port is not None, "invalidRequest")
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"
        started = time.monotonic()
        conn = None
        try:
            if parsed.scheme == "https":
                import socket
                ctx = ssl.create_default_context()

                class _LoopbackHTTPS(http.client.HTTPSConnection):
                    def connect(self_conn):
                        raw_sock = socket.create_connection(("127.0.0.1", parsed.port), timeout=self_conn.timeout)
                        self_conn.sock = ctx.wrap_socket(raw_sock, server_hostname=parsed.hostname)

                conn = _LoopbackHTTPS(parsed.hostname, parsed.port, timeout=4.0, context=ctx)
            else:
                conn = http.client.HTTPConnection("127.0.0.1", parsed.port, timeout=4.0)
            host_hdr = f"{parsed.hostname}:{parsed.port}"
            conn.request("GET", target, headers={"Host": host_hdr, "User-Agent": "SSHBay-LocalProbe/1"})
            resp = conn.getresponse()
            resp.read(16384)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            ok = 200 <= resp.status < 400
            return {
                "url": url,
                "ok": ok,
                "statusCode": resp.status,
                "latencyMs": elapsed_ms,
                "detail": f"HTTP {resp.status} {resp.reason}".strip(),
            }
        except (OSError, http.client.HTTPException) as error:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            return {
                "url": url,
                "ok": False,
                "statusCode": None,
                "latencyMs": elapsed_ms,
                "detail": str(error)[:160] or "Connection failed",
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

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

    def inspect(self, kind: str, targets: list[str]) -> dict:
        from production_apt import ProductionAptBackend
        from sshd_kex import inspect_sshd_pq_kex
        if kind == "serviceRestart":
            require(len(targets) == 1 and targets[0] in self.allowed_services, "unitPolicyChanged")
            return self.unit(targets[0], require_running=False)
        if kind == "aptRefresh":
            return ProductionAptBackend(self).inspect_refresh()
        if kind == "packageUpdate":
            return ProductionAptBackend(self).inspect_packages(targets)
        if kind == "configureSshdPqKex":
            require(len(targets) == 0, "invalidRequest")
            return inspect_sshd_pq_kex(self.policy)
        raise Rejected("invalidRequest")

    def unit(self, name: str, require_running: bool = True) -> dict:
        require(name in self.allowed_services, "unitPolicyChanged")
        properties = "Id,LoadState,ActiveState,SubState,InvocationID,MainPID,FragmentPath,DropInPaths,NeedDaemonReload"
        output = run(["/usr/bin/systemctl", "show", "--no-pager", "--property=" + properties, "--", name])
        values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        require(values.get("Id") == name and values.get("NeedDaemonReload") == "no", "unitPolicyChanged")
        require(values.get("LoadState") == "loaded", "unitNotRunning")
        if require_running:
            require(values.get("ActiveState") == "active" and values.get("SubState") == "running", "unitNotRunning")
            require(len(values.get("InvocationID", "")) == 32, "unitIdentityUnavailable")
        else:
            require(values.get("ActiveState") in ("active", "inactive", "failed"), "unitNotRunning")
            inv = values.get("InvocationID", "")
            require(inv == "" or len(inv) == 32, "unitIdentityUnavailable")
        fragment = values.get("FragmentPath", "")
        require(bool(fragment), "unitPolicyChanged")
        unit_sha = verify_systemd_file(Path(fragment))
        drop_ins = {}
        for drop in values.get("DropInPaths", "").split():
            if drop:
                drop_ins[drop] = verify_systemd_file(Path(drop))
        return {
            "unit": name,
            "unitSha256": unit_sha,
            "dropInSha256": drop_ins,
            "invocationId": values.get("InvocationID", ""),
            "mainPid": values.get("MainPID", "0"),
        }

    def perform(self, manifest: dict) -> None:
        from production_apt import ProductionAptBackend
        kind = manifest["kind"]
        if kind == "serviceRestart":
            name = manifest["targets"][0]
            try:
                baseline_now = self.unit(name, require_running=False)
            except EffectNotStarted:
                raise
            except Rejected as error:
                raise EffectNotStarted(error.code, "preconditions") from error
            if baseline_now != manifest["baseline"]:
                raise EffectNotStarted("evidenceChanged", "preconditions")
            try:
                run(["/usr/bin/systemctl", "restart", "--", name], timeout=60)
                deadline = time.monotonic() + 10.0
                while True:
                    try:
                        observed = self.unit(name, require_running=True)
                        if observed["invocationId"] != manifest["baseline"]["invocationId"]:
                            return
                    except Rejected:
                        pass
                    if time.monotonic() >= deadline:
                        raise Rejected("verificationFailed")
                    time.sleep(0.3)
            except Rejected as error:
                try:
                    st = run(["/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "--", name], timeout=5).strip()
                    if st not in ("activating", "deactivating", "reloading"):
                        raise DefiniteFailure(error.code, "execution") from error
                except DefiniteFailure:
                    raise
                except Rejected:
                    pass
                raise
        elif kind == "aptRefresh":
            ProductionAptBackend(self).perform_refresh(manifest)
        elif kind == "packageUpdate":
            ProductionAptBackend(self).perform_packages(manifest)
        elif kind == "configureSshdPqKex":
            from sshd_kex import perform_sshd_pq_kex
            perform_sshd_pq_kex(self.policy, manifest)
        else:
            raise Rejected("invalidRequest")

    def can_retire_stale_unresolved(self) -> bool:
        try:
            return run(["/usr/bin/dpkg", "--audit"], timeout=10).strip() == ""
        except Rejected:
            return False

    def launch(self, operation_id: str, kind: str = "serviceRestart") -> None:
        from contract import operation_id as validate_id
        validate_id(operation_id)
        args = [
            "/usr/bin/systemd-run", "--quiet", "--collect",
            "--unit=sshbay-action-" + operation_id,
            "--property=Type=exec",
            "--property=RuntimeMaxSec=" + ("120" if kind in ("serviceRestart", "configureSshdPqKex") else "300"),
            "--property=KillMode=control-group",
            "--property=PrivateTmp=yes",
            "--property=UMask=0077",
        ]
        if kind in ("serviceRestart", "configureSshdPqKex"):
            args.append("--property=PrivateNetwork=yes")
        args.extend(["/usr/bin/python3", "-I", "-B", CODE + "/main.py", "--worker", operation_id])
        run(args, timeout=15)

    def job_active(self, operation_id: str):
        from contract import operation_id as validate_id
        validate_id(operation_id)
        try:
            state = run(["/usr/bin/systemctl", "show", "sshbay-action-" + operation_id + ".service",
                         "--property=ActiveState", "--value"], timeout=5).strip()
            return state in ("activating", "active", "deactivating", "reloading")
        except Rejected:
            return None
