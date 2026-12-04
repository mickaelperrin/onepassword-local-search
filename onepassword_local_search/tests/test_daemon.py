"""Tests for the daemon: framing, the lock policy, quota, enrolment and audit.

The interesting ones here are not about happy paths. They pin down the properties
that are easy to write and easy to lose: that polling `status` cannot hold a
session open forever, that one authorisation cannot be spent on unlimited
secrets, that one client's authorisation does not extend to another, and that no
secret ever reaches the audit log.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from onepassword_local_search.daemon.audit import AuditLog
from onepassword_local_search.daemon.peers import AlreadyEnrolled, PeerRegistry
from onepassword_local_search.daemon.protocol import (
    Command,
    ErrorCode,
    NON_REFRESHING,
    SECRET_BEARING,
    ProtocolError,
    Request,
    encode_error,
    encode_ok,
)
from onepassword_local_search.daemon.session import (
    DaemonSession,
    LockPolicy,
    QuotaExceeded,
    QuotaPolicy,
    State,
)


class FakeClock:
    """A clock we drive, so expiry can be tested without waiting for it."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestProtocol:
    def test_a_valid_request_decodes(self):
        request = Request.decode(b'{"id":7,"cmd":"get","params":{"item_uuid":"x"},"token":"t"}')
        assert request.cmd == "get"
        assert request.params == {"item_uuid": "x"}
        assert request.token == "t"

    def test_malformed_json_is_named(self):
        with pytest.raises(ProtocolError, match="malformed JSON"):
            Request.decode(b"{not json")

    def test_a_non_object_is_refused(self):
        with pytest.raises(ProtocolError, match="JSON object"):
            Request.decode(b"[1,2,3]")

    def test_a_future_protocol_version_is_refused(self):
        """Better a named refusal than silently misreading a newer shape."""
        with pytest.raises(ProtocolError, match="not supported"):
            Request.decode(b'{"v":99,"cmd":"ping"}')

    def test_a_missing_command_is_refused(self):
        with pytest.raises(ProtocolError, match="missing command"):
            Request.decode(b'{"v":1}')

    def test_an_oversized_request_is_refused_not_buffered(self):
        with pytest.raises(ProtocolError, match="too large"):
            Request.decode(b"x" * (1024 * 1024 + 1))

    def test_responses_are_newline_terminated(self):
        """The framing relies on it, and json.dumps escapes any newline inside."""
        assert encode_ok(1, {"a": "b\nc"}).endswith(b"\n")
        assert encode_ok(1, {"a": "b\nc"}).count(b"\n") == 1

    def test_error_responses_carry_a_code(self):
        decoded = json.loads(encode_error(3, ErrorCode.LOCKED, "nope"))
        assert decoded["ok"] is False
        assert decoded["error"]["code"] == "locked"

    def test_status_and_ping_are_declared_non_refreshing(self):
        """If this ever loosens, Raycast's polling would hold sessions open
        forever and the ten-minute expiry would never fire."""
        assert Command.STATUS in NON_REFRESHING
        assert Command.PING in NON_REFRESHING
        assert Command.GET not in NON_REFRESHING

    def test_secret_bearing_commands_are_declared(self):
        assert SECRET_BEARING == {Command.GET, Command.TOTP}


class TestSessionStates:
    @pytest.fixture
    def session(self):
        clock = FakeClock()
        session = DaemonSession(clock=clock, wall_clock=FakeClock(500.0))
        session._clock = clock
        return session, clock

    def test_without_keys_everything_is_locked(self, session):
        state, _ = session
        assert state.state_for("cli") is State.LOCKED

    def test_with_keys_but_no_authorisation_it_is_unauthorized(self, session):
        state, _ = session
        state.adopt(_FakeAccountService())
        assert state.state_for("cli") is State.UNAUTHORIZED

    def test_authorising_makes_it_serve(self, session):
        state, _ = session
        state.adopt(_FakeAccountService())
        state.authorize("cli")
        assert state.state_for("cli") is State.AUTHORIZED

    def test_idling_drops_to_unauthorized_but_keeps_the_keys(self, session):
        """The distinction the whole design rests on: after ten minutes you need
        a fingerprint, not a master password."""
        state, clock = session
        state.adopt(_FakeAccountService())
        state.authorize("cli")
        clock.advance(LockPolicy().idle_ttl_s + 1)
        state.tick()
        assert state.state_for("cli") is State.UNAUTHORIZED
        assert state.has_keys is True

    def test_the_hard_limit_discards_the_keys(self, session):
        state, clock = session
        state.adopt(_FakeAccountService())
        state.authorize("cli")
        clock.advance(LockPolicy().hard_ttl_s + 1)
        state.tick()
        assert state.state_for("cli") is State.LOCKED
        assert state.has_keys is False

    def test_clock_drift_is_read_as_a_suspend(self):
        """The monotonic clock stops while macOS sleeps and the wall clock does
        not, so their divergence measures the nap with no PyObjC dependency."""
        monotonic = FakeClock(1000.0)
        wall = FakeClock(5000.0)
        session = DaemonSession(clock=monotonic, wall_clock=wall)
        session.adopt(_FakeAccountService())
        session.authorize("cli")

        monotonic.advance(1)
        wall.advance(3600)  # an hour of wall time, a second of uptime
        events = session.tick()

        assert any("suspend" in event for event in events)
        assert session.state_for("cli") is State.UNAUTHORIZED
        assert session.has_keys is True

    def test_ordinary_jitter_is_not_read_as_a_suspend(self):
        monotonic = FakeClock(1000.0)
        wall = FakeClock(5000.0)
        session = DaemonSession(clock=monotonic, wall_clock=wall)
        session.adopt(_FakeAccountService())
        session.authorize("cli")
        monotonic.advance(5)
        wall.advance(6)
        assert not any("suspend" in event for event in session.tick())
        assert session.state_for("cli") is State.AUTHORIZED


class TestPerClientAuthorisation:
    def test_one_client_authorising_does_not_authorise_another(self):
        """Raycast proving presence must not silently authorise a terminal."""
        session = DaemonSession()
        session.adopt(_FakeAccountService())
        session.authorize("raycast")
        assert session.state_for("raycast") is State.AUTHORIZED
        assert session.state_for("cli") is State.UNAUTHORIZED

    def test_quotas_are_counted_per_client(self):
        policy = LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=2, max_secrets_per_minute=99))
        session = DaemonSession(policy=policy)
        session.adopt(_FakeAccountService())
        for name in ("raycast", "cli"):
            session.authorize(name)
        session.spend_secret("raycast")
        session.spend_secret("raycast")
        with pytest.raises(QuotaExceeded):
            session.spend_secret("raycast")
        session.spend_secret("cli")  # unaffected


class TestQuota:
    def test_an_authorisation_cannot_be_spent_without_limit(self):
        """A time window alone bounds nothing: an open one permits draining every
        item. The quota is what turns that into something loud."""
        policy = LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=3, max_secrets_per_minute=99))
        session = DaemonSession(policy=policy)
        session.adopt(_FakeAccountService())
        session.authorize("cli")
        for _ in range(3):
            session.spend_secret("cli")
        with pytest.raises(QuotaExceeded, match="authenticate again"):
            session.spend_secret("cli")

    def test_the_rate_limit_bites_before_the_total(self):
        clock = FakeClock()
        policy = LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=99, max_secrets_per_minute=2))
        session = DaemonSession(policy=policy, clock=clock)
        session.adopt(_FakeAccountService())
        session.authorize("cli")
        session.spend_secret("cli")
        session.spend_secret("cli")
        with pytest.raises(QuotaExceeded, match="in a minute"):
            session.spend_secret("cli")

    def test_the_rate_limit_recovers_with_time(self):
        clock = FakeClock()
        policy = LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=99, max_secrets_per_minute=1))
        session = DaemonSession(policy=policy, clock=clock)
        session.adopt(_FakeAccountService())
        session.authorize("cli")
        session.spend_secret("cli")
        clock.advance(61)
        session.spend_secret("cli")

    def test_reauthorising_restores_the_budget(self):
        """Proving presence again is what buys the next allowance."""
        policy = LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=1, max_secrets_per_minute=99))
        session = DaemonSession(policy=policy)
        session.adopt(_FakeAccountService())
        session.authorize("cli")
        session.spend_secret("cli")
        with pytest.raises(QuotaExceeded):
            session.spend_secret("cli")
        session.authorize("cli")
        session.spend_secret("cli")

    def test_status_reports_what_is_left(self):
        policy = LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=5))
        session = DaemonSession(policy=policy)
        session.adopt(_FakeAccountService())
        session.authorize("cli")
        session.spend_secret("cli")
        assert session.describe("cli")["secrets_remaining"] == 4


class TestReEnrolment:
    """Enrolling a name that already exists used to replace its token without a word.

    That silently invalidates the token the client already holds -- which is exactly
    how a working Raycast token died mid-session, and why every copy then fell back to
    `op` with nothing on screen to say so.
    """

    def test_enrolling_an_existing_name_is_refused(self, tmp_path):
        registry = PeerRegistry(tmp_path / "clients.json")
        held = registry.enroll("raycast")

        with pytest.raises(AlreadyEnrolled):
            registry.enroll("raycast")

        assert registry.identify(held) == "raycast"

    def test_replacing_is_explicit_and_retires_the_old_token(self, tmp_path):
        registry = PeerRegistry(tmp_path / "clients.json")
        old = registry.enroll("raycast")

        new = registry.enroll("raycast", replace=True)

        assert registry.identify(new) == "raycast"
        assert registry.identify(old) is None

    def test_the_cli_renews_its_own_lost_token_without_asking(self, tmp_path, monkeypatch):
        """The CLI's token is managed by the daemon itself. Its file lost, the old token
        is unrecoverable anyway, so renewing it is not the silent replacement above."""
        from onepassword_local_search.daemon import server

        monkeypatch.setenv("OP_LOCAL_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.setenv("OP_LOCAL_RUNTIME_DIR", str(tmp_path / "run"))
        first = server.ensure_cli_token()
        (tmp_path / "run" / "cli.token").unlink()

        second = server.ensure_cli_token()

        assert second != first
        assert PeerRegistry(tmp_path / "state" / "clients.json").identify(second) == "cli"


class TestEnrolCommand:
    """The same rule, from the command a user actually types."""

    @staticmethod
    def enrol(tmp_path, *flags):
        env = {**os.environ, "OP_LOCAL_STATE_DIR": str(tmp_path), "OP_LOCAL_RUNTIME_DIR": str(tmp_path)}
        return subprocess.run(
            [sys.executable, "-m", "onepassword_local_search", "client", "enroll", "--name", "raycast", *flags],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def test_a_second_enrolment_is_refused_and_prints_no_token(self, tmp_path):
        first = self.enrol(tmp_path)
        assert first.returncode == 0, first.stderr

        second = self.enrol(tmp_path)

        assert second.returncode != 0
        output = second.stdout + second.stderr
        assert "already enrolled" in output
        assert "--replace" in output
        assert "Paste this token" not in output

    def test_replace_mints_a_new_token(self, tmp_path):
        self.enrol(tmp_path)

        replaced = self.enrol(tmp_path, "--replace")

        assert replaced.returncode == 0, replaced.stderr
        assert "Paste this token" in replaced.stdout


class TestPeerRegistry:
    def test_enrolling_returns_a_token_that_identifies_its_client(self, tmp_path):
        registry = PeerRegistry(tmp_path / "clients.json")
        token = registry.enroll("raycast")
        assert registry.identify(token) == "raycast"

    def test_only_the_hash_is_stored(self, tmp_path):
        """Losing the file must mean re-enrolling, not leaking."""
        path = tmp_path / "clients.json"
        registry = PeerRegistry(path)
        token = registry.enroll("raycast")
        assert token not in path.read_text()

    def test_the_file_is_not_world_readable(self, tmp_path):
        path = tmp_path / "clients.json"
        PeerRegistry(path).enroll("raycast")
        assert path.stat().st_mode & 0o077 == 0

    def test_an_unknown_token_identifies_nobody(self, tmp_path):
        registry = PeerRegistry(tmp_path / "clients.json")
        registry.enroll("raycast")
        assert registry.identify("not-a-real-token") is None
        assert registry.identify(None) is None
        assert registry.identify("") is None

    def test_revoking_ends_access(self, tmp_path):
        registry = PeerRegistry(tmp_path / "clients.json")
        token = registry.enroll("raycast")
        assert registry.revoke("raycast") is True
        assert registry.identify(token) is None

    def test_clients_are_independent(self, tmp_path):
        registry = PeerRegistry(tmp_path / "clients.json")
        first = registry.enroll("raycast")
        second = registry.enroll("cli")
        assert registry.identify(first) == "raycast"
        assert registry.identify(second) == "cli"


class TestAuditLog:
    def test_a_read_is_recorded(self, tmp_path):
        log = AuditLog(tmp_path / "audit.log")
        log.record(client="raycast", action="get", item_uuid="abc", field="password")
        entries = log.tail()
        assert entries[-1]["item"] == "abc"
        assert entries[-1]["client"] == "raycast"

    def test_the_value_is_never_written(self, tmp_path):
        """The log answers 'what was read', not 'what was it'."""
        path = tmp_path / "audit.log"
        log = AuditLog(path)
        log.record(client="raycast", action="get", item_uuid="abc", field="password")
        assert "password" in path.read_text()  # the field name is fine
        entry = json.loads(path.read_text().strip())
        assert "value" not in entry
        assert set(entry) == {"at", "client", "action", "item", "account", "field", "outcome"}

    def test_the_file_is_not_world_readable(self, tmp_path):
        path = tmp_path / "audit.log"
        AuditLog(path).record(client="c", action="get", item_uuid="a")
        assert path.stat().st_mode & 0o077 == 0

    def test_it_does_not_grow_without_bound(self, tmp_path):
        from onepassword_local_search.daemon.audit import MAX_LINES

        log = AuditLog(tmp_path / "audit.log")
        for index in range(MAX_LINES + 50):
            log.record(client="c", action="get", item_uuid=f"item-{index}")
        assert len(log.tail(MAX_LINES + 100)) <= MAX_LINES

    def test_a_failure_to_log_never_breaks_the_read(self, tmp_path):
        """An unwritable log must not take the daemon down with it."""
        unwritable = tmp_path / "nope" / "audit.log"
        unwritable.parent.mkdir()
        unwritable.parent.chmod(0o500)
        try:
            AuditLog(unwritable).record(client="c", action="get", item_uuid="a")
        finally:
            unwritable.parent.chmod(0o700)


class _FakeAccountService:
    """Just enough to look unlocked to the session."""

    def __init__(self) -> None:
        self.decryptors = {"account": object()}

    def lock(self) -> None:
        self.decryptors = {}


class TestConfigurableTtls:
    """The honest answer to "I am asked too often".

    Widening the window means a live process holds its keys longer; it does not
    create a secret at rest, which is what storing the master password would do.
    """

    def test_defaults_apply_without_configuration(self, monkeypatch):
        monkeypatch.delenv("OP_LOCAL_IDLE_TTL", raising=False)
        monkeypatch.delenv("OP_LOCAL_HARD_TTL", raising=False)
        policy = LockPolicy()
        assert policy.idle_ttl_s == 10 * 60
        assert policy.hard_ttl_s == 12 * 60 * 60

    def test_the_environment_overrides_them(self, monkeypatch):
        monkeypatch.setenv("OP_LOCAL_IDLE_TTL", "120")
        monkeypatch.setenv("OP_LOCAL_HARD_TTL", "86400")
        policy = LockPolicy()
        assert policy.idle_ttl_s == 120
        assert policy.hard_ttl_s == 86400

    @pytest.mark.parametrize("bad", ["", "abc", "-1", "0"])
    def test_a_malformed_value_falls_back_rather_than_disabling_the_limit(self, monkeypatch, bad):
        """A typo in a launchd plist must never be read as "no limit"."""
        monkeypatch.setenv("OP_LOCAL_HARD_TTL", bad)
        assert LockPolicy().hard_ttl_s == 12 * 60 * 60


class TestMinuteWindow:
    """`status` exposes the sliding minute, counted across every process of a client.

    A caller that paces itself on its own reads cannot see another process of the
    same client: a `--apply` run right after a dry run hit the 11th read that way
    (2026-12-04). The daemon is the only place that sees them all.
    """

    def _session(self, clock):
        session = DaemonSession(policy=LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=99)), clock=clock)
        session.adopt(_FakeAccountService())
        session.authorize("cli")
        return session

    def test_minute_window_counts_recent_reads_and_when_they_free(self):
        clock = FakeClock()
        session = self._session(clock)
        for _ in range(3):
            session.spend_secret("cli")
            clock.advance(1)
        described = session.describe("cli")
        assert described["secrets_this_minute"] == 3
        assert described["max_secrets_per_minute"] == 10
        # oldest read is 3 s old
        assert described["minute_frees_in"] == pytest.approx(57)

        clock.advance(61)
        described = session.describe("cli")
        assert described["secrets_this_minute"] == 0
        assert described["minute_frees_in"] == 0

    def test_minute_window_reading_never_mutates_the_reads(self):
        clock = FakeClock()
        session = self._session(clock)
        session.spend_secret("cli")
        clock.advance(61)
        session.describe("cli")
        assert len(session.clients["cli"].recent_reads) == 1

    def test_minute_window_line_rendered_by_status(self, monkeypatch, capsys):
        from onepassword_local_search.CliSimple import CliSimple

        status = {
            "state": "authorized", "biometry": "stub", "biometry_usable": True,
            "idle_expires_in": None, "hard_expires_in": None, "secrets_remaining": 22,
            "secrets_this_minute": 3, "max_secrets_per_minute": 10, "minute_frees_in": 57.6,
            "sealed_until": None, "accounts": [],
        }

        class _Client:
            def request(self, cmd, params=None, timeout=None):
                return status

        cli = CliSimple("op-local", "status")
        monkeypatch.setattr(cli, "_client", lambda: _Client())
        cli.run()
        # sync-autoupdate-locks parses this exact line; its bats stub copies it.
        assert "this minute    : 3 of 10, frees in 58s\n" in capsys.readouterr().out


class TestStatusJson:
    def test_status_json_prints_the_daemon_dict(self, monkeypatch, capsys):
        from onepassword_local_search.CliSimple import CliSimple

        status = {"state": "authorized", "secrets_this_minute": 4, "max_secrets_per_minute": 10,
                  "minute_frees_in": 31.2, "secrets_remaining": 21}

        class _Client:
            def request(self, cmd, params=None, timeout=None):
                return status

        cli = CliSimple("op-local", "status", "--json")
        monkeypatch.setattr(cli, "_client", lambda: _Client())
        cli.run()
        assert json.loads(capsys.readouterr().out) == status
