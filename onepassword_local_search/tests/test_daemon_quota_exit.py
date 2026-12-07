"""How the CLI side reports a daemon refusal: never in silence.

A quota refusal used to fall back to a local unlock, which prompted for a master
password; with stdin on /dev/null that prompt failed and the script reading the
secret could only say "unreadable". The refusal now surfaces as exit code 75.

A presence refusal (`unauthorized`, `biometry_unavailable`) is named on stderr;
without a controlling terminal it raises `DaemonRefused` (exit 77) instead of
falling back to a prompt nobody can answer. Every other refusal that falls back
is named on stderr too, and a master password prompt with no terminal says which
account it wanted and that `op-local unlock` is the way out.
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


PRESENCE_REFUSALS = [ErrorCode.UNAUTHORIZED, ErrorCode.BIOMETRY_UNAVAILABLE]


def _terminal(monkeypatch, present):
    monkeypatch.setattr(onepassword_module, "_has_controlling_tty", lambda: present)


class TestPresenceRefusal:
    @pytest.mark.parametrize("code", PRESENCE_REFUSALS)
    def test_refusal_without_terminal_raises(self, monkeypatch, capsys, code):
        from onepassword_local_search.exceptions.DaemonRefused import DaemonRefused

        _fake_client(monkeypatch, get=DaemonFailure(code, "no presence"))
        _terminal(monkeypatch, False)
        op, calls = _bare_onepassword(monkeypatch)
        with pytest.raises(DaemonRefused) as excinfo:
            op.get("someuuid", "password", output=False)
        assert excinfo.value.code == code
        assert calls == []
        assert f"daemon refused ({code})" in capsys.readouterr().err

    @pytest.mark.parametrize("code", PRESENCE_REFUSALS)
    def test_refusal_with_terminal_falls_back_even_with_redirected_stdin(self, monkeypatch, capsys, code):
        import io

        monkeypatch.setattr("sys.stdin", io.StringIO(""))
        _fake_client(monkeypatch, get=DaemonFailure(code, "no presence"))
        _terminal(monkeypatch, True)
        op, calls = _bare_onepassword(monkeypatch)
        with pytest.raises(RuntimeError, match="local"):
            op.get("someuuid", "password", output=False)
        assert calls == ["unlock"]
        assert f"daemon refused ({code})" in capsys.readouterr().err

    def test_refusal_exit_code_is_77_from_the_cli(self, monkeypatch, capsys):
        from onepassword_local_search import CliSimple as cli_module
        from onepassword_local_search.exceptions.DaemonRefused import DaemonRefused

        class _RefusingOnePassword:
            def __init__(self, *args, **kwargs):
                pass

            def get(self, *args, **kwargs):
                raise DaemonRefused(ErrorCode.UNAUTHORIZED, "no presence")

        monkeypatch.setattr(cli_module, "OnePassword", _RefusingOnePassword)
        with pytest.raises(SystemExit) as excinfo:
            cli_module.CliSimple("op-local", "get", "someuuid", "password").run()
        assert excinfo.value.code == 77
        captured = capsys.readouterr()
        assert "unauthorized" in captured.err
        assert captured.out == ""

    @pytest.mark.parametrize("code", [ErrorCode.LOCKED, ErrorCode.UNTRUSTED_PEER])
    def test_refusal_other_codes_fall_back_but_are_named(self, monkeypatch, capsys, code):
        _fake_client(monkeypatch, get=DaemonFailure(code, "nope"))
        op, calls = _bare_onepassword(monkeypatch)
        with pytest.raises(RuntimeError, match="local"):
            op.get("someuuid", "password", output=False)
        assert calls == ["unlock"]
        assert f"op-local: daemon refused ({code})" in capsys.readouterr().err

    def test_refusal_prompt_without_terminal_is_explained(self, monkeypatch, capsys):
        from onepassword_local_search import CliSimple as cli_module

        def _eof(prompt):
            raise EOFError()

        monkeypatch.setattr(onepassword_module, "getpass", _eof)

        class _PromptingOnePassword:
            def __init__(self, *args, **kwargs):
                pass

            def get(self, *args, **kwargs):
                onepassword_module._prompt_for_password("me@example.com")

        monkeypatch.setattr(cli_module, "OnePassword", _PromptingOnePassword)
        with pytest.raises(SystemExit) as excinfo:
            cli_module.CliSimple("op-local", "get", "someuuid", "password").run()
        assert excinfo.value.code == 1
        err = capsys.readouterr().err
        assert "me@example.com" in err
        assert "op-local unlock" in err
