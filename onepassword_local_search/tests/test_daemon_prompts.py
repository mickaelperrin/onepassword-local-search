"""A Touch ID prompt waits on a human; the daemon must not wait on someone who left.

Found on the live daemon. A client that gave up after 10 s left its prompt pending for
the whole 60 s, every request behind it queued for as long, and each answer finally
written to a closed socket surfaced as an ERROR traceback. Reading the code for that
turned up a second fault: two requests arriving together from one client -- what
Raycast does on mount, one per account -- raised two prompts in a row, where one
proves exactly the same thing.
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

from onepassword_local_search.daemon.client import DaemonClient
from onepassword_local_search.daemon.protocol import NO_KEYS_REQUIRED, Command, Request
from onepassword_local_search.daemon.server import Server
from onepassword_local_search.daemon.service import DaemonError
from onepassword_local_search.macos.biometrics import Verdict
from onepassword_local_search.tests.test_daemon_service import StubBiometrics, build_service, call


class HumanBiometrics(StubBiometrics):
    """A prompt that stays open until the human answers, or until its requester leaves."""

    def __init__(self) -> None:
        super().__init__()
        self.answered = threading.Event()
        self.started = threading.Event()
        self.saw_abandonment = threading.Event()

    def authenticate(self, reason: str, abandoned: threading.Event | None = None) -> Verdict:
        self.calls += 1
        self.started.set()
        # Longer than any test's wait, so only an answer or an abandonment ends it.
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self.answered.wait(0.02):
                return Verdict(True, "stub")
            if abandoned is not None and abandoned.is_set():
                self.saw_abandonment.set()
                return Verdict(False, "stub", "the client left")
        return Verdict(False, "stub", "nobody answered before the test deadline")


def keys_held_presence_lapsed(fixture_db, tmp_path, human: HumanBiometrics):
    """Unlocked, then as after a wake from sleep: the keys stay, presence must be proven."""
    service = build_service(fixture_db, tmp_path, biometrics=StubBiometrics())
    call(service, Command.UNLOCK, client="raycast")
    service.session.deauthorize_all()
    service.biometrics = human
    return service


class TestOnePromptPerClient:
    def test_concurrent_requests_from_one_client_share_a_single_prompt(self, fixture_db, tmp_path):
        human = HumanBiometrics()
        service = keys_held_presence_lapsed(fixture_db, tmp_path, human)
        served = []

        def request():
            served.append(call(service, Command.VAULTS, client="raycast"))

        threads = [threading.Thread(target=request) for _ in range(2)]
        for thread in threads:
            thread.start()
        assert human.started.wait(2)
        time.sleep(0.2)  # the second request has arrived while the prompt is open
        human.answered.set()
        for thread in threads:
            thread.join(5)

        assert len(served) == 2
        assert human.calls == 1


class TestDepartedClients:
    def test_a_request_whose_client_left_stops_waiting_on_its_prompt(self, fixture_db, tmp_path):
        human = HumanBiometrics()
        service = keys_held_presence_lapsed(fixture_db, tmp_path, human)
        abandoned = threading.Event()
        outcome: dict = {}

        def request():
            started = time.monotonic()
            try:
                service.handle(Request(id=1, cmd=Command.VAULTS), "raycast", abandoned=abandoned)
            except DaemonError as exc:
                outcome["code"] = exc.code
            outcome["elapsed"] = time.monotonic() - started

        thread = threading.Thread(target=request)
        thread.start()
        assert human.started.wait(2)
        abandoned.set()
        thread.join(5)

        assert human.saw_abandonment.is_set()
        assert outcome["elapsed"] < 1.5

    def test_a_queued_request_whose_client_left_never_prompts(self, fixture_db, tmp_path):
        human = HumanBiometrics()
        service = keys_held_presence_lapsed(fixture_db, tmp_path, human)
        first = threading.Thread(target=lambda: call(service, Command.VAULTS, client="raycast"))
        first.start()
        assert human.started.wait(2)

        abandoned = threading.Event()
        left = threading.Event()

        def queued():
            try:
                service.handle(Request(id=2, cmd=Command.VAULTS), "raycast", abandoned=abandoned)
            except DaemonError:
                pass
            left.set()

        second = threading.Thread(target=queued)
        second.start()
        time.sleep(0.1)
        abandoned.set()

        assert left.wait(1.5), "the queued request waited on a prompt that was not its own"
        assert human.calls == 1
        human.answered.set()
        first.join(5)
        second.join(5)


@pytest.fixture
def running_server(fixture_db, tmp_path):
    human = HumanBiometrics()
    service = keys_held_presence_lapsed(fixture_db, tmp_path, human)
    token = service.peers.enroll("raycast")
    # Short on purpose: `sun_path` is capped at 104 bytes on Darwin.
    socket_path = Path(tempfile.mkdtemp(prefix="opl-", dir="/tmp")) / "d.sock"
    server = Server(service=service, socket_path=socket_path)
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=lambda: loop.run_until_complete(server.serve()), daemon=True)
    thread.start()
    for _ in range(250):
        if socket_path.exists():
            break
        time.sleep(0.02)

    yield socket_path, token, human

    human.answered.set()
    loop.call_soon_threadsafe(server.stop)
    thread.join(timeout=5)
    loop.close()


class TestOverSocket:
    def test_a_client_that_hangs_up_abandons_its_prompt_quietly(self, running_server, caplog):
        socket_path, token, human = running_server
        caplog.set_level(logging.INFO)

        connection = socket.socket(socket.AF_UNIX)
        connection.connect(str(socket_path))
        request = {"id": 1, "v": 1, "cmd": Command.VAULTS, "params": {}, "token": token}
        connection.sendall(json.dumps(request).encode() + b"\n")
        assert human.started.wait(2)
        connection.close()

        assert human.saw_abandonment.wait(1.5), "the prompt outlived the client that asked for it"
        time.sleep(0.3)  # let the handler finish writing to nobody
        errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
        assert errors == [], [record.getMessage() for record in errors]


class TestClientPatience:
    """The CLI's client gave every request 5 s -- shorter than a finger.

    Worse than a timeout: `op-local get` treats an unreachable daemon as a reason to
    decrypt locally, so a Touch ID answered at second six was dismissed and followed by
    a prompt for the master passwords -- exactly the friction the daemon exists to end.
    """

    COMMANDS = [value for name, value in vars(Command).items() if name.isupper()]

    def test_every_command_that_can_prompt_waits_at_human_scale(self):
        for command in self.COMMANDS:
            if command in NO_KEYS_REQUIRED:
                continue
            budget = DaemonClient().budget_for(command)
            assert budget >= 30, f"{command} gives up after {budget}s, before a human can answer"

    def test_commands_that_never_prompt_still_fail_fast(self):
        for command in NO_KEYS_REQUIRED:
            if command == Command.UNLOCK:
                continue  # waits on biometry and typed passwords: human-scale on purpose
            assert DaemonClient().budget_for(command) <= 5, command

    def test_a_request_answered_after_six_seconds_of_touch_id_is_served(self, running_server):
        socket_path, token, human = running_server
        threading.Timer(6, human.answered.set).start()

        vaults = DaemonClient(socket_path=socket_path, token=token).request(Command.VAULTS)

        assert isinstance(vaults, list)
        assert human.calls == 1
