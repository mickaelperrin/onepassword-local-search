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
    RAYCAST_BACKEND_REQUIREMENT,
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

        assert pin.requirement == RAYCAST_BACKEND_REQUIREMENT
        assert "com.raycast.macos" in pin.parent_requirement


RAYCAST_RUNTIMES = sorted(
    (Path.home() / "Library/Application Support/com.raycast.macos/node/runtime").glob("node-*/bin/node")
)


def statically_satisfies(path: Path, requirement_text: str) -> bool:
    import Security
    from Foundation import NSURL

    _, static = Security.SecStaticCodeCreateWithPath(NSURL.fileURLWithPath_(str(path)), 0, None)
    status, compiled = Security.SecRequirementCreateWithString(requirement_text, 0, None)
    assert status == 0, f"requirement does not compile: {requirement_text}"
    return static is not None and Security.SecStaticCodeCheckValidity(static, 0, compiled) == 0


class TestRaycastBackendRequirement:
    """Raycast replaced the official Node.js by its own re-signed build on 2026-11: a
    pin bound to the old signature refused every request and the extension fell back to
    `op` without a word. Checked against the runtimes actually installed."""

    @pytest.mark.skipif(not RAYCAST_RUNTIMES, reason="no Raycast Node.js runtime installed")
    @pytest.mark.parametrize("runtime", RAYCAST_RUNTIMES, ids=lambda p: p.parent.parent.name)
    def test_every_installed_raycast_runtime_is_accepted(self, runtime):
        assert statically_satisfies(runtime, RAYCAST_BACKEND_REQUIREMENT)

    def test_another_program_is_still_refused(self):
        assert not statically_satisfies(PYTHON, RAYCAST_BACKEND_REQUIREMENT)


FIRST_TOUCH = r"""
import sys, threading
import Foundation, Security  # imported, not resolved: PyObjC resolves a symbol on its first touch
from onepassword_local_search.daemon import peer_identity

barrier, failures = threading.Barrier(16), []

def first_touch():
    barrier.wait()
    try:
        Security, _NSData, _NSURL = peer_identity._frameworks()
        Security.SecCodeCopyGuestWithAttributes
        Security.SecCodeCheckValidity
    except Exception as exc:
        failures.append(repr(exc))

threads = [threading.Thread(target=first_touch) for _ in range(16)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
print(failures)
sys.exit(1 if failures else 0)
"""


class TestConcurrentFirstChecks:
    """Found on the live daemon, a minute after pinning Raycast.

    Raycast mounts with several requests at once, so the very first pin checks of a
    fresh daemon run on several threads together -- and PyObjC resolves Security's
    symbols lazily, with a `funcmap.pop(name)` two threads can race on. One lost the
    race with `KeyError: 'SecCodeCopyGuestWithAttributes'`; the exception escaped
    `verify`, the connection dropped, and the extension fell back to `op` for the rest
    of its worker.
    """

    def test_first_touches_from_many_threads_resolve_every_symbol(self):
        # The race only exists on first touch, so each attempt needs a fresh process.
        # Measured beforehand: 15 fresh processes out of 30 lost it, 16 threads each.
        # Twenty attempts miss it on unfixed code about once in a million runs.
        # (A first version imported Foundation inside each thread; the import lock then
        # staggered the threads enough to hide the race, and the test passed unfixed.)
        for attempt in range(20):
            result = subprocess.run([sys.executable, "-c", FIRST_TOUCH], capture_output=True, text=True, timeout=60)
            assert result.returncode == 0, f"attempt {attempt}: {result.stdout} {result.stderr[-800:]}"

    def test_an_internal_error_is_a_refusal_never_an_exception(self, peer, monkeypatch):
        verifier = PeerVerifier()

        def broken(*args):
            raise KeyError("SecCodeCopyGuestWithAttributes")

        monkeypatch.setattr(verifier, "_check", broken)

        verdict = verifier.verify(peer, Pin(OFFICIAL_NODE_REQUIREMENT))

        assert not verdict.ok
        assert "cannot check" in verdict.detail

    def test_a_refusal_caused_by_an_internal_error_is_not_remembered(self, peer, monkeypatch):
        """Transient by nature. Cached, it would lock the extension out of the daemon
        until the backend restarts."""
        verifier = PeerVerifier()
        real = verifier._check
        monkeypatch.setattr(verifier, "_check", lambda *args: (_ for _ in ()).throw(KeyError("x")))
        pin = Pin(designated_requirement(PYTHON))
        verifier.verify(peer, pin)

        monkeypatch.setattr(verifier, "_check", real)

        assert verifier.verify(peer, pin).ok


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
