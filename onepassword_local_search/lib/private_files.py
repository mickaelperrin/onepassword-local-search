"""Files the daemon owns, opened so that a planted link cannot redirect them.

The daemon can hold Full Disk Access, and its state lives in directories any process of
the same user may write to. A symbolic link left where the daemon expects its own file
(`audit.log`, `cli.token`, `clients.json`, ...) would make it truncate, append to or
`chmod` whatever the link points at, with an access the planting process does not have: a
confused deputy. A hard link does the same without being a link at all.

So these files are opened with `O_NOFOLLOW`, checked on the open descriptor (a regular
file, ours, one name only) and `chmod`-ed through that descriptor, never through the path.
Whole-file writes go through a temporary file renamed into place: `rename` replaces a link
sitting at the destination instead of following it.

Directories get the same treatment: a state directory that is a link, or someone else's,
is refused rather than used.
"""

from __future__ import annotations

import errno
import os
import stat
import tempfile
from pathlib import Path


class UnsafePath(OSError):
    """A path the daemon owns turned out to be a link, a foreign file or a shared one."""


def ensure_private_dir(path: Path | str) -> None:
    """Create the directory if needed and make it 0700, refusing a link or a foreign owner."""
    path = Path(path)
    try:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
    except FileExistsError as exc:
        # `exist_ok` lets a dangling link through as an error of this kind.
        raise UnsafePath(f"{path} exists and is not a plain directory") from exc
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise UnsafePath(f"{path} is not a plain directory: {exc.strerror}") from exc
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            raise UnsafePath(f"{path} belongs to another user")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def open_private(path: Path | str, flags: int, mode: int = 0o600) -> int:
    """`os.open` for a file of ours: no link followed, checked, and set to `mode`."""
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafePath(f"{path} is a symbolic link") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafePath(f"{path} is not a regular file")
        if info.st_uid != os.geteuid():
            raise UnsafePath(f"{path} belongs to another user")
        if info.st_nlink != 1:
            raise UnsafePath(f"{path} has several names (a hard link)")
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        raise
    return fd


def append_private(path: Path | str, text: str) -> None:
    fd = open_private(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(text)


def read_private(path: Path | str) -> str:
    """Read a file of ours. Raises FileNotFoundError when it is missing, as `open` does."""
    fd = open_private(path, os.O_RDONLY)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        return handle.read()


def write_private(path: Path | str, text: str, mode: int = 0o600) -> None:
    """Replace the file's content atomically; a link at `path` is replaced, never followed."""
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def refuse_link(path: Path | str) -> None:
    """For files another program opens by path (SQLite, the Swift helper): refuse a link."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise UnsafePath(f"{path} is a symbolic link")
    if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
        raise UnsafePath(f"{path} has several names (a hard link)")
