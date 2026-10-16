"""An append-only record of every secret handed out.

Not a barrier -- it stops nothing. What it buys is the ability to answer "what was
read, and when?" after the fact, which is the question you cannot answer at all
once a window has closed and left no trace. It also makes a bulk read visible in
hindsight even if the quota did not stop it.

The value is never written. The point is to know that item X was read by client Y
at time T, not to keep a second copy of the secret in a file with weaker
protection than the one it came from.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from onepassword_local_search.lib.private_files import (
    append_private,
    ensure_private_dir,
    read_private,
    write_private,
)

#: Rotated rather than grown without bound; a few thousand lines is plenty of
#: history for the question this answers.
MAX_LINES = 5000


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path

    def record(self, *, client: str, action: str, item_uuid: str, field: str | None = None,
               account_uuid: str | None = None, outcome: str = "ok") -> None:
        entry = {
            "at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "client": client,
            "action": action,
            "item": item_uuid,
            "account": account_uuid,
            "field": field,
            "outcome": outcome,
        }
        try:
            ensure_private_dir(self.path.parent)
            append_private(self.path, json.dumps(entry, separators=(",", ":")) + "\n")
            self._rotate_if_needed()
        except OSError:
            # Losing an audit line must never fail the read that produced it:
            # the alternative is an outage every time the disk is full. A link planted
            # where the log belongs (UnsafePath) is refused the same way: no line is
            # written through it, and the read goes on.
            pass

    def _rotate_if_needed(self) -> None:
        try:
            lines = read_private(self.path).splitlines(keepends=True)
        except OSError:
            return
        if len(lines) <= MAX_LINES:
            return
        write_private(self.path, "".join(lines[-MAX_LINES:]))

    def tail(self, count: int = 50) -> list[dict]:
        try:
            lines = read_private(self.path).splitlines(keepends=True)
        except OSError:
            return []
        entries = []
        for line in lines[-count:]:
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
        return entries
