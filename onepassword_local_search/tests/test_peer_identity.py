"""Pinning a client's token to the program it was issued to.

Real processes throughout: a child Python connects to a socket this test holds, and
its code signature and its parent's are checked for real. Every rule is exercised in
both directions -- accepted and refused -- so none of these can pass by failing to
tell programs apart.
"""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("Security")

from onepassword_local_search.daemon.client import DaemonClient, DaemonFailure  # noqa: E402
from onepassword_local_search.daemon.peer_identity import (  # noqa: E402
    OFFICIAL_NODE_REQUIREMENT,
    RAYCAST_APP,
    PeerVerifier,
    Pin,
    designated_requirement,
    parent_is_genuine,
    raycast_pin,
)
from onepassword_local_search.daemon.peers import PeerRegistry  # noqa: E402
from onepassword_local_search.daemon.protocol import Command, ErrorCode  # noqa: E402
from onepassword_local_search.daemon.server import Server  # noqa: E402
from onepassword_local_search.tests.test_daemon_service import build_service  # noqa: E402

PYTHON = Path(sys.executable).resolve()
CLIENT = "import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(1)"


@pytest.fixture
def peer():
    """Our end of a connection whose other end is a child Python -- whose parent is us."""
    path = Path(tempfile.mkdtemp(prefix="opl-", dir="/tmp")) / "p.sock"
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen(1)
    child = subprocess.Popen([sys.executable, "-c", CLIENT, str(path)])
    connection, _ = server.accept()
    yield connection
    connection.sendall(b"x")
    connection.close()
    server.close()
    child.wait(5)


class TestPeerVerifier:
    def test_the_program_a_client_is_pinned_to_is_accepted(self, peer):
        assert PeerVerifier().verify(peer, Pin(designated_requirement(PYTHON))).ok

    def test_any_other_program_is_refused(self, peer):
        verdict = PeerVerifier().verify(peer, Pin(OFFICIAL_NODE_REQUIREMENT))

        assert not verdict.ok
        assert "not the program" in verdict.detail

    def test_the_right_parent_is_accepted(self, peer):
        python = designated_requirement(PYTHON)
        assert PeerVerifier().verify(peer, Pin(python, parent_requirement=python)).ok

    def test_the_right_program_launched_by_anything_else_is_refused(self, peer):
        """The Raycast case: an official Node.js run from a terminal passes the first
        requirement and must fail on its parent."""
        verdict = PeerVerifier().verify(
            peer, Pin(designated_requirement(PYTHON), parent_requirement=OFFICIAL_NODE_REQUIREMENT)
        )

        assert not verdict.ok
        assert "not launched by" in verdict.detail

    def test_a_process_is_checked_once_then_remembered(self, peer, monkeypatch):
        """About 4 ms per check against a 1 ms request: uncached, the pin would
        quadruple the latency it guards."""
        verifier = PeerVerifier()
        calls = []
        real = verifier._check
        monkeypatch.setattr(verifier, "_check", lambda *args: calls.append(1) or real(*args))
        pin = Pin(designated_requirement(PYTHON))

        verifier.verify(peer, pin)
        verifier.verify(peer, pin)

        assert len(calls) == 1

    def test_a_parent_younger_than_its_child_holds_a_recycled_pid(self):
        assert parent_is_genuine(child_start=(100, 0), parent_start=(99, 500))
        assert not parent_is_genuine(child_start=(100, 0), parent_start=(100, 1))

    @pytest.mark.skipif(not RAYCAST_APP.exists(), reason="Raycast is not installed")
    def test_the_raycast_pin_is_raycast_own_requirement(self):
        pin = raycast_pin()

        assert pin.requirement == OFFICIAL_NODE_REQUIREMENT
        assert "com.raycast.macos" in pin.parent_requirement


class TestPinnedRegistry:
    def test_a_pin_is_kept_with_the_client(self, tmp_path):
        registry = PeerRegistry(tmp_path / "clients.json")
        token = registry.enroll("raycast")

        registry.pin("raycast", Pin("identifier x", parent_requirement="identifier y"))

        client = PeerRegistry(tmp_path / "clients.json").find(token)
        assert (client.requirement, client.parent_requirement) == ("identifier x", "identifier y")

    def test_pinning_keeps_the_token(self, tmp_path):
        """Pinning must not mean pasting a new token into Raycast."""
        registry = PeerRegistry(tmp_path / "clients.json")
        token = registry.enroll("raycast")

        registry.pin("raycast", Pin("identifier x"))

        assert registry.identify(token) == "raycast"

    def test_unpinning_clears_both_requirements(self, tmp_path):
        registry = PeerRegistry(tmp_path / "clients.json")
        token = registry.enroll("raycast")
        registry.pin("raycast", Pin("identifier x", parent_requirement="identifier y"))

        registry.unpin("raycast")

        client = registry.find(token)
        assert (client.requirement, client.parent_requirement) == (None, None)

    def test_only_an_enrolled_client_can_be_pinned(self, tmp_path):
        with pytest.raises(KeyError):
            PeerRegistry(tmp_path / "clients.json").pin("nobody", Pin("identifier x"))


class TestPinnedOverSocket:
    @pytest.fixture
    def running(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        socket_path = Path(tempfile.mkdtemp(prefix="opl-", dir="/tmp")) / "d.sock"
        server = Server(service=service, socket_path=socket_path)
        loop = asyncio.new_event_loop()
        thread = threading.Thread(target=lambda: loop.run_until_complete(server.serve()), daemon=True)
        thread.start()
        for _ in range(250):
            if socket_path.exists():
                break
            time.sleep(0.02)
        yield socket_path, service.peers
        loop.call_soon_threadsafe(server.stop)
        thread.join(timeout=5)
        loop.close()

    def test_a_token_used_from_the_wrong_program_is_refused(self, running):
        socket_path, peers = running
        token = peers.enroll("raycast")
        peers.pin("raycast", Pin(OFFICIAL_NODE_REQUIREMENT))

        with pytest.raises(DaemonFailure) as caught:
            DaemonClient(socket_path=socket_path, token=token).request(Command.PING)

        assert caught.value.code == ErrorCode.UNTRUSTED_PEER
        assert "pinned" in str(caught.value)

    def test_a_token_used_from_its_program_is_served(self, running):
        socket_path, peers = running
        token = peers.enroll("terminal")
        peers.pin("terminal", Pin(designated_requirement(PYTHON)))

        assert DaemonClient(socket_path=socket_path, token=token).request(Command.PING)["pong"] is True

    def test_an_unpinned_client_is_served_as_before(self, running):
        socket_path, peers = running
        token = peers.enroll("cli")

        assert DaemonClient(socket_path=socket_path, token=token).request(Command.PING)["pong"] is True


@pytest.mark.skipif(not RAYCAST_APP.exists(), reason="Raycast is not installed")
class TestPinCommand:
    @staticmethod
    def op_local(tmp_path, *args):
        env = {**os.environ, "OP_LOCAL_STATE_DIR": str(tmp_path), "OP_LOCAL_RUNTIME_DIR": str(tmp_path)}
        return subprocess.run(
            [sys.executable, "-m", "onepassword_local_search", "client", *args],
            capture_output=True, text=True, env=env, timeout=60,
        )

    def test_pinning_raycast_keeps_its_token_and_shows_in_the_list(self, tmp_path):
        enrolled = self.op_local(tmp_path, "enroll", "--name", "raycast")
        token = enrolled.stdout.split("recovered:")[1].split()[0]

        pinned = self.op_local(tmp_path, "pin", "--name", "raycast", "--preset", "raycast")

        assert pinned.returncode == 0, pinned.stderr
        assert PeerRegistry(tmp_path / "clients.json").identify(token) == "raycast"
        listing = self.op_local(tmp_path, "list").stdout
        assert "raycast" in listing and "pinned" in listing
