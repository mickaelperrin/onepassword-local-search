"""Where the daemon keeps its socket and its state.

The socket is NOT under `~/.op/`: `op-daemon.sock` already lives there and belongs
to the 1Password CLI. It is not under `$TMPDIR` either, because nothing guarantees
the Node worker Raycast spawns inherits the same `_CS_DARWIN_USER_TEMP_DIR`, while
a path derived from the home directory is computable identically on both sides.

It is deliberately short. `sun_path` is capped at 104 bytes on Darwin, and
`~/Library/Application Support/...` spends 75 of them before the filename.
"""

from __future__ import annotations

from os import environ
from pathlib import Path

from onepassword_local_search.lib.private_files import ensure_private_dir

RUNTIME_DIR = Path.home() / ".op-local"
STATE_DIR = Path.home() / "Library/Application Support/op-local"


def socket_path() -> Path:
    override = environ.get("OP_LOCAL_SOCKET")
    return Path(override) if override else runtime_dir() / "daemon.sock"


def runtime_dir() -> Path:
    return Path(environ.get("OP_LOCAL_RUNTIME_DIR") or RUNTIME_DIR)


def state_dir() -> Path:
    return Path(environ.get("OP_LOCAL_STATE_DIR") or STATE_DIR)


def lock_path() -> Path:
    return runtime_dir() / "daemon.lock"


def clients_path() -> Path:
    return state_dir() / "clients.json"


def audit_path() -> Path:
    return state_dir() / "audit.log"


def unlock_chains_path() -> Path:
    """Which account's master password is kept in which item. Holds no secret."""
    return state_dir() / "unlock-chains.json"


def ensure_dirs() -> None:
    for directory in (runtime_dir(), state_dir()):
        ensure_private_dir(directory)
