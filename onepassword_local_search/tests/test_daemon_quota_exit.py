"""How the CLI side reports a daemon refusal: loudly for quota, quietly otherwise.

A quota refusal used to fall back to a local unlock, which prompted for a master
password; with stdin on /dev/null that prompt failed and the script reading the
secret could only say "unreadable". The refusal now surfaces as exit code 75.
"""

from __future__ import annotations

import pytest

from onepassword_local_search import OnePassword as onepassword_module
from onepassword_local_search.daemon import client as client_module
from onepassword_local_search.daemon.client import DaemonFailure, DaemonUnavailable
from onepassword_local_search.daemon.protocol import ErrorCode
from onepassword_local_search.exceptions.DaemonQuotaExceeded import DaemonQuotaExceeded


def _fake_client(monkeypatch, *, available=True, get=None, status=None):
    class _Client:
        def __init__(self, *args, **kwargs):
            pass

        def available(self):
            return available

        def request(self, cmd, params=None, timeout=None):
            handler = get if cmd == "get" else status
            if isinstance(handler, BaseException):
                raise handler
            return handler

    monkeypatch.setattr(client_module, "DaemonClient", _Client)


def _bare_onepassword(monkeypatch):
    """An OnePassword whose local unlock is observable and never prompts."""
    op = onepassword_module.OnePassword.__new__(onepassword_module.OnePassword)
    calls = []

    class _Accounts:
        decryptors: dict = {}

    op.accountService = _Accounts()
    op.mappingStore = type("M", (), {"lookup": staticmethod(lambda uuid: None)})()
    monkeypatch.setattr(op, "ensure_unlocked", lambda: calls.append("unlock") or (_ for _ in ()).throw(RuntimeError("local")))
    return op, calls


class TestQuotaExit:
    def test_quota_exit_raises_without_local_fallback(self, monkeypatch):
        _fake_client(monkeypatch, get=DaemonFailure(ErrorCode.QUOTA_EXCEEDED, "more than 10 secrets in a minute"))
        op, calls = _bare_onepassword(monkeypatch)
        with pytest.raises(DaemonQuotaExceeded, match="10 secrets"):
            op.get("someuuid", "password", output=False)
        assert calls == []

    def test_quota_exit_other_failures_keep_the_local_fallback(self, monkeypatch):
        _fake_client(monkeypatch, get=DaemonUnavailable("no socket"))
        op, calls = _bare_onepassword(monkeypatch)
        with pytest.raises(RuntimeError, match="local"):
            op.get("someuuid", "password", output=False)
        assert calls == ["unlock"]

    def test_quota_exit_code_is_75_from_the_cli(self, monkeypatch, capsys):
        from onepassword_local_search import CliSimple as cli_module

        class _QuotaOnePassword:
            def __init__(self, *args, **kwargs):
                pass

            def get(self, *args, **kwargs):
                raise DaemonQuotaExceeded("more than 10 secrets in a minute")

        monkeypatch.setattr(cli_module, "OnePassword", _QuotaOnePassword)
        with pytest.raises(SystemExit) as excinfo:
            cli_module.CliSimple("op-local", "get", "someuuid", "password").run()
        assert excinfo.value.code == 75
        captured = capsys.readouterr()
        assert "quota exceeded" in captured.err
        assert captured.out == ""


class TestIsAuthenticatedDaemon:
    def test_is_authenticated_daemon_with_keys(self, monkeypatch):
        _fake_client(monkeypatch, status={"has_keys": True})
        op, calls = _bare_onepassword(monkeypatch)
        assert op.is_authenticated() is True
        assert calls == []

    def test_is_authenticated_daemon_without_keys_answers_locally(self, monkeypatch):
        _fake_client(monkeypatch, status={"has_keys": False})
        op, _ = _bare_onepassword(monkeypatch)
        assert op.is_authenticated() is False

    def test_is_authenticated_daemon_absent_answers_locally(self, monkeypatch):
        _fake_client(monkeypatch, available=False, status={"has_keys": True})
        op, _ = _bare_onepassword(monkeypatch)
        op.accountService.decryptors = {"acc": object()}
        assert op.is_authenticated() is True
        op.accountService.decryptors = {}
        assert op.is_authenticated() is False
