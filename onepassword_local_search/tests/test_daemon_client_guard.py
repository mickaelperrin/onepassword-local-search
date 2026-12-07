"""The client token never leaves for a socket that fails the ownership check.

`DaemonClient.request()` checks the socket itself, before it reads the token, so
every caller inherits the check. A rejected socket is told apart from a missing
daemon: a daemon may be running behind it and still hold keys.
"""

from __future__ import annotations

import os
import socket
import tempfile
from pathlib import Path

import pytest

from onepassword_local_search.daemon import paths
from onepassword_local_search.daemon.client import (
    DaemonClient,
    DaemonSocketRejected,
    DaemonUnavailable,
)


@pytest.fixture
def listening_socket():
    """A real listening socket in a group-writable directory, so the check fails."""
    directory = Path(tempfile.mkdtemp(dir="/tmp"))
    os.chmod(directory, 0o770)
    path = directory / "d.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)
    server.setblocking(False)
    try:
        yield path, server
    finally:
        server.close()
        path.unlink(missing_ok=True)
        directory.rmdir()


@pytest.fixture
def plain_file():
    directory = Path(tempfile.mkdtemp(dir="/tmp"))
    os.chmod(directory, 0o700)
    path = directory / "d.sock"
    path.write_text("not a socket")
    try:
        yield path
    finally:
        path.unlink()
        directory.rmdir()


@pytest.fixture
def token_reads(monkeypatch):
    reads = []

    def _runtime_dir():
        reads.append("runtime_dir")
        raise AssertionError("the token must not be read")

    monkeypatch.setattr(paths, "runtime_dir", _runtime_dir)
    return reads


def _no_connection_accepted(server):
    with pytest.raises(BlockingIOError):
        server.accept()


class TestRequestGuard:
    def test_group_writable_directory_is_rejected_before_the_token(self, listening_socket, token_reads):
        path, server = listening_socket
        with pytest.raises(DaemonSocketRejected, match="refusing"):
            DaemonClient(socket_path=path, token=None).request("status")
        assert token_reads == []
        _no_connection_accepted(server)

    def test_plain_file_is_rejected_before_the_token(self, plain_file, token_reads):
        with pytest.raises(DaemonSocketRejected):
            DaemonClient(socket_path=plain_file, token=None).request("status")
        assert token_reads == []

    def test_missing_socket_is_plain_unavailable(self, tmp_path, token_reads):
        with pytest.raises(DaemonUnavailable) as excinfo:
            DaemonClient(socket_path=tmp_path / "absent.sock", token=None).request("status")
        assert not isinstance(excinfo.value, DaemonSocketRejected)
        assert token_reads == []


class TestCliOnRejectedSocket:
    @pytest.fixture(autouse=True)
    def _point_at(self, listening_socket, monkeypatch):
        path, _ = listening_socket
        monkeypatch.setattr(paths, "socket_path", lambda: path)

    def _run(self, *argv):
        from onepassword_local_search.CliSimple import CliSimple

        with pytest.raises(SystemExit) as excinfo:
            CliSimple("op-local", *argv).run()
        return excinfo.value.code

    def test_status_reports_rejected_socket(self, capsys):
        assert self._run("status") == 1
        assert "daemon: socket rejected" in capsys.readouterr().out

    def test_lock_does_not_claim_nothing_to_lock(self, capsys):
        assert self._run("lock") != 0
        captured = capsys.readouterr()
        output = captured.out + captured.err
        assert "may still hold keys" in output
        assert "nothing to lock" not in output

    def test_unlock_does_not_suggest_daemon_run(self, capsys):
        assert self._run("unlock") == 1
        err = capsys.readouterr().err
        assert "daemon run" not in err
        assert "refusing" in err
