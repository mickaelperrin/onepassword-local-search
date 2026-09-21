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
from pathlib import Path

from onepassword_local_search.daemon import paths

LABEL = "fr.dkod.op-local"
AGENTS_DIR = Path.home() / "Library/LaunchAgents"
LOG_DIR = Path.home() / "Library/Logs/op-local"


def plist_path() -> Path:
    return AGENTS_DIR / f"{LABEL}.plist"


def build_plist(executable: str | None = None) -> dict:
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
        "EnvironmentVariables": {
            "OP_LOCAL_RUNTIME_DIR": str(paths.runtime_dir()),
            "OP_LOCAL_STATE_DIR": str(paths.state_dir()),
        },
    }


def install(executable: str | None = None) -> Path:
    AGENTS_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    target = plist_path()
    with open(target, "wb") as handle:
        plistlib.dump(build_plist(executable), handle)
    target.chmod(0o644)
    _bootout()
    subprocess.run(["launchctl", "bootstrap", f"gui/{_uid()}", str(target)], check=False)
    return target


def uninstall() -> None:
    _bootout()
    plist_path().unlink(missing_ok=True)


def _bootout() -> None:
    subprocess.run(
        ["launchctl", "bootout", f"gui/{_uid()}/{LABEL}"],
        check=False,
        capture_output=True,
    )


def _uid() -> int:
    import os

    return os.getuid()
