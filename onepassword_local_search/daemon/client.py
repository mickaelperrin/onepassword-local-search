"""Talking to the daemon from Python.

One connection per request, closed straight after. Connecting to a unix socket
costs a fraction of a millisecond, well under the noise of the round trip, and a
pooled connection would mean owning its lifecycle in a CLI process that exists
for 50 ms. The Node client in the Raycast extension follows the same rule for a
sharper reason: a lingering handle keeps a Raycast worker's event loop alive.
"""

from __future__ import annotations

import json
import os
import socket
import stat
from pathlib import Path

from onepassword_local_search.daemon import paths
from onepassword_local_search.daemon.protocol import MAX_RESPONSE_BYTES, PROTOCOL_VERSION

DEFAULT_TIMEOUT_S = 5.0
#: Unlocking waits on a human: a biometric prompt and up to two typed passwords.
UNLOCK_TIMEOUT_S = 180.0


class DaemonUnavailable(Exception):
    """No daemon answered: no socket, refused, or malformed reply."""


class DaemonFailure(Exception):
    """The daemon answered, and said no."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def socket_looks_usable(path: Path | None = None) -> bool:
    """Cheap pre-flight that never touches the socket.

    Ownership and permissions are checked on both the socket and its parent,
    because this channel carries passwords in the clear: a socket someone else
    can write to, or sitting in a directory someone else can write to, is one
    that could have been replaced.
    """
    path = path or paths.socket_path()
    try:
        info = path.stat()
        parent = path.parent.stat()
    except OSError:
        return False
    if not stat.S_ISSOCK(info.st_mode):
        return False
    if info.st_uid != os.getuid() or parent.st_uid != os.getuid():
        return False
    if parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return False
    return True


class DaemonClient:
    def __init__(
        self,
        socket_path: Path | None = None,
        token: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        self.socket_path = socket_path or paths.socket_path()
        self.timeout = timeout
        self._token = token

    @property
    def token(self) -> str:
        if self._token is None:
            try:
                self._token = (paths.runtime_dir() / "cli.token").read_text().strip()
            except OSError:
                self._token = ""
        return self._token

    def available(self) -> bool:
        return socket_looks_usable(self.socket_path)

    def request(self, cmd: str, params: dict | None = None, timeout: float | None = None):
        payload = json.dumps(
            {
                "id": 1,
                "v": PROTOCOL_VERSION,
                "cmd": cmd,
                "params": params or {},
                "token": self.token,
            },
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"

        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(timeout or self.timeout)
        try:
            connection.connect(str(self.socket_path))
            connection.sendall(payload)
            chunks = []
            size = 0
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    raise DaemonUnavailable("response exceeded the maximum size")
                if chunks[-1].endswith(b"\n"):
                    break
        except (OSError, socket.timeout) as exc:
            raise DaemonUnavailable(f"cannot reach the daemon at {self.socket_path}: {exc}") from exc
        finally:
            connection.close()

        # One Buffer.concat rather than repeated concatenation: on a multi-megabyte
        # item list the naive form is quadratic.
        raw = b"".join(chunks)
        try:
            response = json.loads(raw)
        except ValueError as exc:
            raise DaemonUnavailable(f"malformed reply from the daemon: {exc}") from exc

        if not isinstance(response, dict):
            raise DaemonUnavailable("the daemon replied with something that is not an object")
        if response.get("ok"):
            return response.get("result")
        error = response.get("error") or {}
        raise DaemonFailure(error.get("code", "internal"), error.get("message", "unknown error"))
