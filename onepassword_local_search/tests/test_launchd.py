"""The login agent: what its plist says, and how `install` wires the signed launcher in.

Nothing here talks to launchd: `launchctl` is recorded, the launcher build is replaced,
and every directory the module writes to is redirected into `tmp_path`.
"""

from __future__ import annotations

import plistlib
import subprocess
import sys
from pathlib import Path

import pytest

from onepassword_local_search.macos import launchd, runner

RUNNER_BINARY = "/x/OpLocalDaemon.app/Contents/MacOS/OpLocalDaemon"


# --- The plist (S1) -----------------------------------------------------------------


def test_plist_with_a_launcher_starts_it_alone_and_names_its_bundle(tmp_path, monkeypatch):
    monkeypatch.setenv("OP_LOCAL_RUNTIME_DIR", str(tmp_path / "run"))

    plist = launchd.build_plist(executable="/v/bin/python", runner=RUNNER_BINARY)

    assert plist["ProgramArguments"] == [RUNNER_BINARY]
    assert plist["AssociatedBundleIdentifiers"] == [runner.BUNDLE_ID]


def test_plist_without_a_launcher_starts_the_interpreter_directly(tmp_path, monkeypatch):
    monkeypatch.setenv("OP_LOCAL_RUNTIME_DIR", str(tmp_path / "run"))

    plist = launchd.build_plist(executable="/v/bin/python")

    assert plist["ProgramArguments"] == ["/v/bin/python", "-m", "onepassword_local_search", "daemon", "run"]
    assert "AssociatedBundleIdentifiers" not in plist


def test_plist_launcher_changes_nothing_else(tmp_path, monkeypatch):
    monkeypatch.setenv("OP_LOCAL_RUNTIME_DIR", str(tmp_path / "run"))

    direct = launchd.build_plist("/v/bin/python", idle_ttl=600, hard_ttl=1296000)
    wrapped = launchd.build_plist("/v/bin/python", idle_ttl=600, hard_ttl=1296000, runner=RUNNER_BINARY)

    for key in ("ProgramArguments", "AssociatedBundleIdentifiers"):
        direct.pop(key, None)
        wrapped.pop(key, None)
    assert direct == wrapped


# --- install / uninstall (S5) -------------------------------------------------------


class Session:
    """What happened, in order, plus the knobs a test turns."""

    def __init__(self):
        self.events: list[str] = []
        self.launchctl: list[list[str]] = []
        self.built_for: list[str] = []
        self.build_kwargs: list[dict] = []
        self.with_helper = True
        self.build_error: runner.RunnerError | None = None
        self.identity = runner.Identity("B" * 40, "Developer ID Application: Jane Doe (A48FV2X6HA)")


@pytest.fixture
def session(tmp_path, monkeypatch) -> Session:
    state = Session()
    apps = tmp_path / "Applications"
    monkeypatch.setattr(launchd, "AGENTS_DIR", tmp_path / "LaunchAgents")
    monkeypatch.setattr(launchd, "LOG_DIR", tmp_path / "Logs")
    monkeypatch.setattr(runner, "APPS_DIR", apps)
    monkeypatch.setenv("OP_LOCAL_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("OP_LOCAL_STATE_DIR", str(tmp_path / "state"))

    def fake_build(python, **kwargs):
        state.events.append("build")
        state.built_for.append(python)
        state.build_kwargs.append(kwargs)
        if state.build_error:
            raise state.build_error
        app = runner.app_path()
        helper = runner.helper_path(app) if state.with_helper else None
        return runner.BuiltRunner(
            app, app / "Contents/MacOS" / runner.APP_NAME, state.identity, rebuilt=True, helper=helper
        )

    def fake_run(command, **_kwargs):
        state.launchctl.append(list(command))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(runner, "build_runner", fake_build)
    monkeypatch.setattr(launchd, "_bootout", lambda: state.events.append("bootout"))
    monkeypatch.setattr(launchd, "_wait_until_gone", lambda *_a, **_k: True)
    monkeypatch.setattr(launchd, "_wait_for_socket", lambda *_a, **_k: True)
    monkeypatch.setattr(launchd.subprocess, "run", fake_run)
    return state


def installed_plist() -> dict:
    return plistlib.loads(launchd.plist_path().read_bytes())


def test_install_builds_the_launcher_for_this_interpreter_and_points_the_plist_at_it(session):
    messages: list[str] = []

    launchd.install(notify=messages.append)

    assert session.built_for == [sys.executable]
    expected = runner.app_path() / "Contents/MacOS" / runner.APP_NAME
    assert installed_plist()["ProgramArguments"] == [str(expected)]
    assert any(str(runner.app_path()) in m and "rebuilt" in m for m in messages)
    assert any(c[:2] == ["launchctl", "bootstrap"] and c[-1] == str(launchd.plist_path()) for c in session.launchctl)


def test_install_builds_before_it_touches_the_running_agent(session):
    launchd.install()

    assert session.events == ["build", "bootout"]


def test_without_the_launcher_install_uses_the_interpreter_and_builds_nothing(session):
    launchd.install(use_runner=False)

    assert session.built_for == []
    assert installed_plist()["ProgramArguments"][0] == sys.executable


def test_a_failed_build_stops_the_install_before_anything_is_changed(session):
    session.build_error = runner.RunnerError("codesign failed (exit 1): keychain is locked")

    with pytest.raises(launchd.InstallError, match="keychain is locked"):
        launchd.install()

    assert "bootout" not in session.events
    assert not launchd.plist_path().exists()
    assert session.launchctl == []


def test_an_ad_hoc_launcher_is_flagged_to_the_user(session):
    session.identity = runner.Identity(runner.AD_HOC, "ad hoc")
    messages: list[str] = []

    launchd.install(notify=messages.append)

    assert any("ad hoc" in m and runner.ENV_IDENTITY in m for m in messages)


def test_the_directories_in_the_plist_are_the_ones_baked_into_the_launcher(session, tmp_path):
    launchd.install()

    (kwargs,) = session.build_kwargs
    environment = installed_plist()["EnvironmentVariables"]
    assert str(kwargs["runtime_dir"]) == environment["OP_LOCAL_RUNTIME_DIR"] == str(tmp_path / "run")
    assert str(kwargs["state_dir"]) == environment["OP_LOCAL_STATE_DIR"] == str(tmp_path / "state")


def test_an_install_without_a_secure_enclave_helper_says_so(session):
    session.with_helper = False
    messages: list[str] = []

    launchd.install(notify=messages.append)

    assert any("no swiftc" in m and "restart" in m for m in messages)


def test_an_install_with_the_helper_does_not_warn_about_it(session):
    messages: list[str] = []

    launchd.install(notify=messages.append)

    assert not any("no swiftc" in m for m in messages)


def test_a_rebuilt_launcher_reminds_the_full_disk_access_grant(session):
    messages: list[str] = []

    launchd.install(notify=messages.append)

    assert any("Full Disk Access" in m and str(runner.app_path()) in m for m in messages)


def test_uninstall_removes_the_bundle_and_says_where_the_entry_may_linger(session):
    app = runner.app_path()
    (app / "Contents").mkdir(parents=True)
    messages: list[str] = []

    launchd.uninstall(notify=messages.append)

    assert not app.exists()
    assert session.events == ["bootout"]
    assert any("Allow in the Background" in m for m in messages)


def test_uninstall_without_a_bundle_stays_quiet(session):
    messages: list[str] = []

    launchd.uninstall(notify=messages.append)

    assert messages == []
