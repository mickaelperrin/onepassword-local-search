"""Running the daemon as a login agent.

A plain `RunAtLoad` agent rather than socket activation. `launch_activate_socket`
is not exposed by PyObjC, driving it through ctypes is brittle, and the payoff
would be nil: idle, holding no keys, the daemon sits in a few tens of megabytes,
and its startup is paid once at login. Socket activation would buy a race at
startup and nothing else.
"""

from __future__ import annotations

import plistlib
import subprocess
import sys
import time
from pathlib import Path

from onepassword_local_search.daemon import paths

#: `launchctl bootout` returns before the job is actually gone, so bootstrapping
#: immediately after fails with "Input/output error". Both waits poll rather than
#: sleep a fixed amount, so the common case stays fast.
TEARDOWN_TIMEOUT_S = 10.0
STARTUP_TIMEOUT_S = 20.0
POLL_INTERVAL_S = 0.2

LABEL = "fr.dkod.op-local"
AGENTS_DIR = Path.home() / "Library/LaunchAgents"
LOG_DIR = Path.home() / "Library/Logs/op-local"


def plist_path() -> Path:
    return AGENTS_DIR / f"{LABEL}.plist"


def build_plist(
    executable: str | None = None,
    idle_ttl: float | None = None,
    hard_ttl: float | None = None,
) -> dict:
    environment = {
        "OP_LOCAL_RUNTIME_DIR": str(paths.runtime_dir()),
        "OP_LOCAL_STATE_DIR": str(paths.state_dir()),
    }
    if idle_ttl is not None:
        environment["OP_LOCAL_IDLE_TTL"] = str(int(idle_ttl))
    if hard_ttl is not None:
        environment["OP_LOCAL_HARD_TTL"] = str(int(hard_ttl))

    return {
        "Label": LABEL,
        "ProgramArguments": [executable or sys.executable, "-m", "onepassword_local_search", "daemon", "run"],
        "RunAtLoad": True,
        "KeepAlive": True,
        # Background: no Dock icon, low scheduling priority. It is a key holder,
        # not an application.
        "ProcessType": "Background",
        # Without this a crash loop would hammer the machine.
        "ThrottleInterval": 10,
        "StandardErrorPath": str(LOG_DIR / "daemon.log"),
        "StandardOutPath": str(LOG_DIR / "daemon.log"),
        "EnvironmentVariables": environment,
    }


class InstallError(Exception):
    """The agent could not be brought up. Carries whatever the log last said."""


def install(
    executable: str | None = None,
    idle_ttl: float | None = None,
    hard_ttl: float | None = None,
) -> Path:
    """Write the agent, load it, and wait until it is actually serving.

    Returning as soon as `launchctl bootstrap` exits was not enough: the socket does
    not exist yet, so anything chained after `daemon install` -- an `unlock`, most
    obviously -- races the daemon's startup and fails with ENOENT. This waits for the
    socket, so a successful return means the daemon is reachable.
    """
    AGENTS_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    target = plist_path()
    with open(target, "wb") as handle:
        plistlib.dump(build_plist(executable, idle_ttl, hard_ttl), handle)
    target.chmod(0o644)

    _bootout()
    if not _wait_until_gone():
        raise InstallError(
            "a previous agent is still loaded and would not unload; "
            f"try `launchctl bootout gui/{_uid()}/{LABEL}` by hand"
        )

    result = subprocess.run(
        ["launchctl", "bootstrap", f"gui/{_uid()}", str(target)],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise InstallError(f"launchctl bootstrap failed: {result.stderr.strip() or result.returncode}")

    if not _wait_for_socket():
        raise InstallError(
            "the agent was loaded but never opened its socket.\n" + _log_tail()
        )
    return target


def uninstall() -> None:
    _bootout()
    _wait_until_gone()
    plist_path().unlink(missing_ok=True)


def restart() -> None:
    """Reload the running agent, picking up new code without a reinstall."""
    subprocess.run(
        ["launchctl", "kickstart", "-k", f"gui/{_uid()}/{LABEL}"],
        check=False,
        capture_output=True,
    )
    _wait_for_socket()


def is_loaded() -> bool:
    return (
        subprocess.run(
            ["launchctl", "print", f"gui/{_uid()}/{LABEL}"],
            check=False,
            capture_output=True,
        ).returncode
        == 0
    )


def _bootout() -> None:
    subprocess.run(
        ["launchctl", "bootout", f"gui/{_uid()}/{LABEL}"],
        check=False,
        capture_output=True,
    )


def _wait_until_gone(timeout: float = TEARDOWN_TIMEOUT_S) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not is_loaded():
            return True
        time.sleep(POLL_INTERVAL_S)
    return not is_loaded()


def _wait_for_socket(timeout: float = STARTUP_TIMEOUT_S) -> bool:
    socket_path = paths.socket_path()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if socket_path.exists():
            return True
        time.sleep(POLL_INTERVAL_S)
    return socket_path.exists()


def _log_tail(lines: int = 15) -> str:
    log = LOG_DIR / "daemon.log"
    try:
        return "".join(log.read_text().splitlines(keepends=True)[-lines:])
    except OSError:
        return f"(no log at {log})"


def _uid() -> int:
    import os

    return os.getuid()
