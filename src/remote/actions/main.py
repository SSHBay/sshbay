#!/usr/bin/python3
"""Root-owned entrypoint. The sudo wrapper permits no command-line arguments."""

import json
import os
from pathlib import Path
import signal
import stat
import sys


def trusted_modules() -> Path:
    source = Path(__file__).absolute().parent
    if str(source) != "/usr/local/lib/sshbay-actions" or os.geteuid() != 0:
        raise PermissionError("Invalid installed helper.")
    for parent in reversed((source, *source.parents)):
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError("Unsafe helper ownership.")
    for module in source.glob("*.py"):
        info = module.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError("Unsafe helper module.")
    return source


def main() -> int:
    internal = len(sys.argv) > 1 and sys.argv[1] in ("--worker", "--recover")
    try:
        source = trusted_modules()
        sys.path.insert(0, str(source))
        from contract import MAX_INPUT, ROOT, Rejected, decode_request, operation_id, require
        from journal import Journal
        from linux_host import ENV, LinuxHost
        from production_host import ProductionHost
        from production_policy import PRODUCTION_POLICY
        from service import ActionService
        os.environ.clear()
        os.environ.update(ENV)
        os.umask(0o077)
        prod_path = Path(PRODUCTION_POLICY)
        iso_path = Path("/etc/sshbay-actions.json")
        has_prod = prod_path.exists() or prod_path.is_symlink()
        has_iso = iso_path.exists() or iso_path.is_symlink()
        require(has_prod != has_iso, "invalidPolicy")
        host = ProductionHost() if has_prod else LinuxHost()
        controller = ActionService(host, Journal(Path(ROOT) / "state" / "journal.sqlite3"))
        if len(sys.argv) == 3 and sys.argv[1] in ("--worker", "--recover"):
            operation_id(sys.argv[2])
            if sys.argv[1] == "--worker":
                return 0 if controller.worker(sys.argv[2]) else 1
            else:
                controller.recover_unclaimed(sys.argv[2])
            return 0
        require(len(sys.argv) == 1)
        def timed_out(signum, frame):
            raise Rejected("requestTimeout")
        signal.signal(signal.SIGALRM, timed_out)
        signal.alarm(20)
        request = decode_request(sys.stdin.buffer.read(MAX_INPUT + 1), production=has_prod)
        result = controller.handle(request)
        signal.alarm(0)
    except Exception as error:
        # No native stderr, paths, tracebacks or package output cross the API.
        code = getattr(error, "code", "helperUnavailable")
        allowed = isinstance(code, str) and len(code) <= 64 and code.isalnum()
        result = {"protocol": 1, "ok": False, "error": code if allowed else "helperUnavailable"}
    sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
    return 1 if internal else 0


if __name__ == "__main__":
    raise SystemExit(main())
