"""Disposable loopback HTTP fixture, controlled only by a root-owned mode file."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import stat
import time

MODE = Path("/var/lib/sshbay-checks/response-mode")


def response_for(mode):
    return {"healthy": (200, b"ready\n", 0), "wrong": (200, b"degraded\n", 0),
            "timeout": (200, b"ready\n", 6), "error": (503, b"unavailable\n", 0)}.get(mode, (503, b"unavailable\n", 0))


def route_response(path, mode):
    return response_for(mode) if path == "/health" else (404, b"not-found\n", 0)


def read_mode():
    try:
        for parent in reversed(MODE.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return "unavailable"
        fd = os.open(MODE, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 32:
                return "unavailable"
            return source.read(33).decode("ascii").strip()
    except (OSError, UnicodeError):
        return "unavailable"


class Handler(BaseHTTPRequestHandler):
    server_version = "SSHBayFixture"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(2)

    def do_GET(self):
        status, body, delay = route_response(self.path, read_mode() if self.path == "/health" else "unavailable")
        if delay:
            time.sleep(delay)
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        self.close_connection = True

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    # Single handler and a fixed queue bound prevent an unbounded thread-per-probe fixture.
    server = HTTPServer(("127.0.0.1", 40223), Handler)
    server.serve_forever(poll_interval=0.25)
