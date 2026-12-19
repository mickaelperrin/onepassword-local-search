"""The daemon is asked before 1Password's database is opened.

From an Eyemux shell, on 2026-12-19, every `op-local get` failed with a bare
`authorization denied`: the CLI opened 1Password's Group Container in its
constructor, TCC refused it to Eyemux (the process responsible for the shell), and
the daemon -- which holds Full Disk Access -- was never asked. The database is now
opened on first use, and a TCC refusal is named, with what to do about it.

The refusal is simulated where SQLite raises it, at `sqlite3.connect`, below the
translation under test, on a path that exists: `StorageService` checks `is_file()` first, so a made-up path would
only ever test "database not found".
"""

from __future__ import annotations

import sqlite3

import pytest

from onepassword_local_search import CliSimple as cli_module
from onepassword_local_search import OnePassword as onepassword_module
from onepassword_local_search.daemon import client as client_module
from onepassword_local_search.services.StorageService import (
    DatabaseAccessDenied,
    StorageService,
)


@pytest.fixture
def tcc_refuses(monkeypatch, tmp_path):
    """Every open of the database is refused as TCC refuses it. Counts the attempts."""
    database = tmp_path / "1password.sqlite"
    database.write_bytes(b"")
    attempts = []

    def _refuse(*args, **kwargs):
        attempts.append(args)
        raise sqlite3.DatabaseError("authorization denied")

    monkeypatch.setattr(sqlite3, "connect", _refuse)
    monkeypatch.setattr(StorageService, "guess_database_path", staticmethod(lambda: str(database)))
    # Neither reads 1Password's container, and neither is under test here.
    monkeypatch.setattr(onepassword_module, "ConfigFileService", lambda: object())
    monkeypatch.setattr(
        onepassword_module, "MappingStore", lambda: type("M", (), {"lookup": staticmethod(lambda uuid: None)})()
    )
    return database, attempts


def _daemon(monkeypatch, *, available, value=None):
    class _Client:
        def __init__(self, *args, **kwargs):
            pass

        def available(self):
            return available

        def request(self, cmd, params=None, timeout=None):
            assert cmd == "get"
            return {"value": value}

    monkeypatch.setattr(client_module, "DaemonClient", _Client)


class TestServedByTheDaemon:
    def test_served_get_never_opens_the_database(self, monkeypatch, tcc_refuses):
        database, attempts = tcc_refuses
        _daemon(monkeypatch, available=True, value="x")

        op = onepassword_module.OnePassword(database_path=str(database))

        assert op.get("someuuid", "password", output=False) == "x"
        assert attempts == []

    def test_served_get_from_the_cli_prints_the_value(self, monkeypatch, capsys, tcc_refuses):
        _, attempts = tcc_refuses
        _daemon(monkeypatch, available=True, value="x")

        cli_module.CliSimple("op-local", "get", "someuuid", "password").run()

        assert capsys.readouterr().out == "x"
        assert attempts == []


class TestNoKeysNoOpen:
    def test_is_authenticated_answers_no_without_opening(self, monkeypatch, tcc_refuses):
        database, attempts = tcc_refuses
        _daemon(monkeypatch, available=False)

        op = onepassword_module.OnePassword(database_path=str(database))

        assert op.is_authenticated() is False
        assert op.is_authenticated(["someaccount"]) is False
        op.lock()
        assert attempts == []


class TestTccRefusalIsNamed:
    @pytest.mark.parametrize("argv", [("get", "someuuid", "password"), ("list",)])
    def test_tcc_refusal_exits_1_with_cause_and_remedy(self, monkeypatch, capsys, tcc_refuses, argv):
        _, attempts = tcc_refuses
        _daemon(monkeypatch, available=False)

        with pytest.raises(SystemExit) as excinfo:
            cli_module.CliSimple("op-local", *argv).run()

        assert excinfo.value.code == 1
        err = capsys.readouterr().err
        assert "TCC" in err
        assert "Full Disk Access" in err
        assert err.strip() != "authorization denied"
        # Refused once, not retried read-write: the fallback would hide the cause.
        assert len(attempts) == 1

    def test_tcc_refusal_skips_the_read_write_fallback(self, tcc_refuses):
        database, attempts = tcc_refuses
        with pytest.raises(DatabaseAccessDenied):
            StorageService(str(database))
        assert len(attempts) == 1


class TestDaemonStatusNamesTheRefusal:
    def test_status_does_not_swallow_a_tcc_refusal(self, monkeypatch, fixture_db, tmp_path):
        """A daemon that lost its Full Disk Access must say so, not list no accounts."""
        from onepassword_local_search.daemon.protocol import ErrorCode
        from onepassword_local_search.daemon.service import DaemonError
        from onepassword_local_search.tests.test_daemon_service import build_service, call

        service = build_service(fixture_db, tmp_path)

        def _refused():
            raise DatabaseAccessDenied(fixture_db.path)

        monkeypatch.setattr(service.storage, "get_accounts", _refused)
        with pytest.raises(DaemonError) as excinfo:
            call(service, "status")
        assert excinfo.value.code == ErrorCode.INTERNAL
        assert "TCC" in excinfo.value.message
