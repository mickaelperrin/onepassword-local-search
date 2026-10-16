"""Custom-uuid mapping, in a database of our own.

1Password's uuid for an item changes when the item moves between vaults, which
breaks any external reference to it. The workaround is a `UUID` field on the item
and an index from that stable value to the current 1Password one.

Version 1.x kept that index in a table it created **inside 1Password's own
database**. That is the single most dangerous thing the old code did: it wrote to
a file another application owns, migrates and checkpoints, from a connection
opened read-write for no other reason. This module is where that index lives now.

Nothing here ever writes to 1Password's database, including `import_legacy`, which
copies a stranded table out and then tells the user how to remove it rather than
removing it itself.
"""

from __future__ import annotations

import os
import sqlite3
from os import environ
from pathlib import Path
from typing import Iterable

from onepassword_local_search.lib.private_files import ensure_private_dir, open_private

DEFAULT_STATE_DIR = Path.home() / "Library/Application Support/op-local"

SCHEMA = """
CREATE TABLE IF NOT EXISTS uuid_mapping (
    op_uuid TEXT PRIMARY KEY NOT NULL,
    custom_uuid TEXT,
    lpass_uuid TEXT
);
CREATE INDEX IF NOT EXISTS uuid_mapping_custom ON uuid_mapping (custom_uuid);
CREATE INDEX IF NOT EXISTS uuid_mapping_lpass ON uuid_mapping (lpass_uuid);
"""


def state_dir() -> Path:
    return Path(environ.get("OP_LOCAL_STATE_DIR") or DEFAULT_STATE_DIR)


class MappingStore:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else state_dir() / "mapping.sqlite"
        self._connection: sqlite3.Connection | None = None

    def _connect(self) -> sqlite3.Connection:
        if self._connection is None:
            ensure_private_dir(self.path.parent)
            # The mapping names items; that is metadata worth keeping to ourselves. The
            # file is created (or checked, and set to 0600) here, through a descriptor
            # that refuses a link, because SQLite will open it by name and follow one.
            os.close(open_private(self.path, os.O_RDWR | os.O_CREAT))
            self._connection = sqlite3.connect(str(self.path))
            self._connection.row_factory = sqlite3.Row
            self._connection.executescript(SCHEMA)
        return self._connection

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def rebuild(self, entries: Iterable[tuple[str, str, str | None]]) -> int:
        """Replace the index wholesale, in one transaction."""
        connection = self._connect()
        with connection:
            connection.execute("DELETE FROM uuid_mapping")
            rows = list(entries)
            connection.executemany(
                "INSERT OR REPLACE INTO uuid_mapping (op_uuid, custom_uuid, lpass_uuid) "
                "VALUES (?, ?, ?)",
                rows,
            )
        return len(rows)

    def lookup(self, value: str) -> str | None:
        """Resolve a custom or LastPass id to a 1Password uuid.

        Both columns are searched rather than requiring a flag: the three id
        formats are distinct enough that asking the caller which one it holds was
        always busywork, and version 0.16 had already stopped requiring it.
        """
        row = self._connect().execute(
            "SELECT op_uuid FROM uuid_mapping WHERE custom_uuid = ? OR lpass_uuid = ?",
            (value, value),
        ).fetchone()
        return row["op_uuid"] if row else None

    def list_all(self) -> list[dict]:
        return [
            dict(row)
            for row in self._connect().execute(
                "SELECT op_uuid, custom_uuid, lpass_uuid FROM uuid_mapping ORDER BY op_uuid"
            )
        ]

    def count(self) -> int:
        return self._connect().execute("SELECT count(*) FROM uuid_mapping").fetchone()[0]

    def import_legacy(self, storage) -> int:
        """Recover a mapping table left behind inside 1Password's database.

        Reads it through the read-only connection and copies it here. It is
        deliberately not deleted: we never write to that file, not even to undo
        our own past damage. The caller is told how to remove it by hand.
        """
        try:
            rows = storage.connection.execute(
                "SELECT op_uuid, custom_uuid, lpass_uuid FROM uuid_mapping"
            ).fetchall()
        except sqlite3.OperationalError:
            return 0  # no stranded table, which is the normal case
        return self.rebuild([(r["op_uuid"], r["custom_uuid"], r["lpass_uuid"]) for r in rows])
