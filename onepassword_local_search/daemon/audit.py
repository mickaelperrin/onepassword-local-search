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
import os
import time
from pathlib import Path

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
            self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, separators=(",", ":")) + "\n")
            os.chmod(self.path, 0o600)
            self._rotate_if_needed()
        except OSError:
            # Losing an audit line must never fail the read that produced it:
            # the alternative is an outage every time the disk is full.
            pass

    def _rotate_if_needed(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                lines = handle.readlines()
        except OSError:
            return
        if len(lines) <= MAX_LINES:
            return
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.writelines(lines[-MAX_LINES:])
        os.chmod(self.path, 0o600)

    def tail(self, count: int = 50) -> list[dict]:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                lines = handle.readlines()
        except OSError:
            return []
        entries = []
        for line in lines[-count:]:
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
        return entries
