"""Asking for the master password, from a process with no terminal.

The daemon runs under launchd, so `getpass` has nothing to read from. AppleScript
does have a way to put a dialog on screen from a background process, and it can
mask the field.

The password comes back on stdout, which is captured in memory. It is never put
in `argv` -- only the e-mail address is interpolated into the script -- and it
never reaches the socket: a client asks the daemon to unlock, and the daemon asks
the user. Raycast therefore never handles the master password at all.
"""

from __future__ import annotations

import subprocess

PROMPT_TIMEOUT_S = 120


class PromptCancelled(Exception):
    """The user dismissed the dialog."""


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def ask_password(email: str, title: str = "op-local") -> str:
    script = (
        f'display dialog "Master password for {_escape(email)}" '
        f'with title "{_escape(title)}" '
        f'default answer "" with hidden answer '
        f'buttons {{"Cancel", "Unlock"}} default button "Unlock"'
    )
    try:
        completed = subprocess.run(
            ["osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=PROMPT_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        raise PromptCancelled("the password dialog timed out") from exc
    except FileNotFoundError as exc:
        raise PromptCancelled("osascript is unavailable") from exc

    if completed.returncode != 0:
        raise PromptCancelled("the password dialog was dismissed")

    marker = "text returned:"
    output = completed.stdout.strip()
    index = output.find(marker)
    if index == -1:
        raise PromptCancelled("unexpected dialog output")
    return output[index + len(marker):]


def is_available() -> bool:
    try:
        subprocess.run(["osascript", "-e", "return 1"], capture_output=True, timeout=5)
        return True
    except (OSError, subprocess.SubprocessError):
        return False
