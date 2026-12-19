"""Read-only access to the 1Password 8 local database.

Rewritten for the schema 1Password 8.12 introduced. The tables the previous
version queried -- `account_objects`, `item_overviews`, `item_details` -- no
longer exist, which is why every command failed with `no such table:
account_objects`. Today the data lives in `accounts`, `vaults`, `items` and
`objects_associated`, with the payload moved into `data` columns holding JSON.

Three rules govern this module, and the first two are not stylistic.

**Never write.** Version 1.x opened the database read-write and created its own
`uuid_mapping` table inside it -- inside a file 1Password owns and migrates. The
connection is opened `mode=ro` and further pinned with `PRAGMA query_only`, so an
attempted write raises rather than succeeds. The uuid mapping now lives in our own
database, in `MappingStore`.

**Never hold a transaction open.** The database is in WAL mode and 1Password
writes to it constantly. A reader that keeps a transaction open prevents the WAL
from being checkpointed, so it grows without bound -- which the user experiences
as 1Password getting slower. Every read is autocommit, and callers are expected to
close between full scans.

**Never interpolate.** The previous version built all fourteen of its queries with
`%`, which was both a latent injection and a real bug on any value containing an
apostrophe.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from os import environ
from pathlib import Path
from platform import system
from typing import Iterator

from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.models.categories import SYSTEM_CATEGORY_UUIDS

#: `objects_associated.type` for a keyset. Measured, not documented.
TYPE_KEYSET = 36

#: `items.data.state`: 0 is active, 1 is trashed. Replaces the old `trashed`
#: column, which no longer exists.
STATE_ACTIVE = 0

MACOS_DB_PATH = (
    "Library/Group Containers/2BUA8C4S2C.com.1password/"
    "Library/Application Support/1Password/Data/1password.sqlite"
)
WINDOWS_DB_PATH = "1password/data/1password.sqlite"

REQUIRED_TABLES = {"accounts", "vaults", "items", "objects_associated"}
REQUIRED_COLUMNS = {
    "accounts": {"account_uuid", "data"},
    "vaults": {"account_uuid", "vault_uuid", "data"},
    "items": {"account_uuid", "vault_uuid", "item_uuid", "data"},
    "objects_associated": {"type", "account_uuid", "key_name", "data"},
}


class UnsupportedSchemaError(ManagedException):
    """The local database is not in a shape this version understands.

    Raised with the difference spelled out, because the whole reason this project
    broke silently for two years is that a schema change surfaced as an opaque
    `no such table`.
    """


#: What SQLite says (SQLITE_AUTH, raised as `sqlite3.DatabaseError`) when macOS
#: refuses the open. Measured from an Eyemux shell on 2026-12-19: the stat passes,
#: `sqlite3.connect` itself fails.
TCC_DENIAL_TEXT = "authorization denied"


class DatabaseAccessDenied(ManagedException):
    """macOS (TCC) refused this process access to 1Password's Group Container.

    TCC judges the *responsible* process: the app that launched the shell, not the
    shell. A terminal app without Full Disk Access therefore cannot open the
    database, while the daemon -- launched by its own app, which holds that access
    -- can. Its own class so that the daemon never mistakes it for an ordinary
    failure and swallows it.
    """

    def __init__(self, path: Path) -> None:
        super().__init__(
            f"macOS (TCC) denied access to the 1Password database ({path}) to the application "
            "responsible for this process.\n"
            "Grant that application Full Disk Access (System Settings > Privacy & Security), "
            "or let the daemon serve the read: `get` goes through it when it holds the keys -- "
            "`op-local unlock` if it is locked, `op-local daemon install` if it is not running. "
            "`list` always needs direct access."
        )


def _is_tcc_denial(error: BaseException) -> bool:
    return isinstance(error, sqlite3.DatabaseError) and TCC_DENIAL_TEXT in str(error).lower()


class StorageService:
    """Reads accounts, keysets, vaults and items. Decrypts nothing."""

    def __init__(self, database_path: str | None = None) -> None:
        self.database_path = Path(database_path or self.guess_database_path())
        if not self.database_path.is_file():
            raise ManagedException(f"1Password database not found at {self.database_path}")
        self.access_mode: str | None = None
        # One connection per thread, never one shared by all. See `connection`.
        self._local = threading.local()
        self._connections: list[sqlite3.Connection] = []
        self._connections_lock = threading.Lock()
        # Opened eagerly on the constructing thread, so a database that cannot be
        # opened at all still fails here rather than on the first read.
        self._open_for_this_thread()

    @property
    def connection(self) -> sqlite3.Connection:
        """This thread's connection, opened on first use.

        Per thread, and the reason is a crash, not a style preference. The daemon
        serves each request on an `asyncio.to_thread` worker. With one connection
        shared by all of them, `_reconnect` on one thread closed the connection
        another thread was in the middle of stepping -- a SIGSEGV at 0x50 in
        `sqlite3_step` on the live daemon, which then came back from launchd with
        no keys. A thread can now only ever close its own connection, which no other
        thread is using.
        """
        connection = getattr(self._local, "connection", None)
        if connection is None:
            connection = self._open_for_this_thread()
        return connection

    def _open_for_this_thread(self) -> sqlite3.Connection:
        connection, self.access_mode = self._connect(self.database_path)
        self._local.connection = connection
        with self._connections_lock:
            self._connections.append(connection)
        return connection

    @staticmethod
    def guess_database_path() -> str:
        override = environ.get("ONEPASSWORD_LOCAL_DATABASE_PATH")
        if override:
            return override
        if system() == "Darwin":
            return str(Path.home() / MACOS_DB_PATH)
        if system() == "Windows":
            local_app_data = environ.get("LocalAppData")
            if not local_app_data:
                raise ManagedException("LocalAppData is not set; cannot locate the database")
            return str(Path(local_app_data) / WINDOWS_DB_PATH)
        raise ManagedException(
            f"unsupported platform {system()!r}; set ONEPASSWORD_LOCAL_DATABASE_PATH"
        )

    @staticmethod
    def _connect(path: Path) -> tuple[sqlite3.Connection, str]:
        """Open read-only, falling back to `query_only` if the WAL refuses.

        `mode=ro` works on the live database today (measured), but SQLite can
        need to write the `-shm` index to join a WAL, so the fallback stays.
        Both paths are write-proof: one refuses at the VFS layer, the other at the
        statement layer.

        `isolation_level=None` is what keeps reads in autocommit, so no implicit
        transaction is ever left open across calls.
        """
        try:
            connection = sqlite3.connect(
                f"{path.as_uri()}?mode=ro", uri=True, isolation_level=None, check_same_thread=False
            )
            connection.execute("SELECT 1 FROM sqlite_master LIMIT 1")
            mode = "mode=ro"
        except sqlite3.DatabaseError as error:
            # A TCC refusal is not a WAL problem: reopening read-write would be refused
            # just the same, and would hide the cause behind a second error.
            if _is_tcc_denial(error):
                raise DatabaseAccessDenied(path) from error
            if not isinstance(error, sqlite3.OperationalError):
                raise
            connection = sqlite3.connect(
                str(path), isolation_level=None, check_same_thread=False
            )
            mode = "query_only"
        connection.execute("PRAGMA query_only = ON")
        connection.execute("PRAGMA busy_timeout = 2000")
        connection.row_factory = sqlite3.Row
        return connection, mode

    def _reconnect(self) -> None:
        """Discard a connection 1Password has invalidated and open a fresh one.

        1Password checkpoints and resets its WAL while we are reading. A connection
        opened `mode=ro` cannot maintain the `-shm` index that joins a WAL, so a reset
        underneath it leaves it reading bytes that are no longer a database. Observed
        on the live database as `sqlite3.DatabaseError: file is not a database`, on a
        file a fresh connection then read perfectly -- 2 accounts, 7822 items.

        There is nothing to repair here, only a stale view to throw away. The module
        docstring already says callers are expected to close between full scans; the
        daemon holds one for its whole lifetime, which is precisely how it met this.
        """
        # Only this thread's connection: see `connection` for the crash that
        # closing a shared one caused.
        stale = getattr(self._local, "connection", None)
        if stale is not None:
            try:
                stale.close()
            except sqlite3.Error:
                pass
            with self._connections_lock:
                if stale in self._connections:
                    self._connections.remove(stale)
            self._local.connection = None
        self._open_for_this_thread()

    def _execute(self, sql: str, parameters: tuple = ()) -> sqlite3.Cursor:
        """The single door every read goes through, so every read survives a reset.

        Retried exactly once. A second failure is a real problem -- a truncated file, a
        schema that changed under us -- and looping on it would turn a broken database
        into a hang.
        """
        try:
            return self.connection.execute(sql, parameters)
        except sqlite3.DatabaseError as error:
            if isinstance(error, sqlite3.OperationalError) and "readonly" in str(error).lower():
                # A refused write. Reopening would not make it succeed, and must not:
                # refusing is the point of this class.
                raise
            if _is_tcc_denial(error):
                raise DatabaseAccessDenied(self.database_path) from error
            self._reconnect()
            try:
                return self.connection.execute(sql, parameters)
            except sqlite3.DatabaseError as retry_error:
                if _is_tcc_denial(retry_error):
                    raise DatabaseAccessDenied(self.database_path) from retry_error
                raise

    def close(self) -> None:
        """Close every thread's connection.

        The one place a connection is closed from a thread that may not own it, and
        it is safe only because it runs at shutdown, once no request is in flight.
        """
        with self._connections_lock:
            connections, self._connections = self._connections, []
        for connection in connections:
            try:
                connection.close()
            except sqlite3.Error:
                pass
        self._local = threading.local()

    def __enter__(self) -> "StorageService":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    # -- integrity and change detection -------------------------------------

    def assert_schema(self) -> None:
        """Fail with a named difference rather than an opaque `no such table`."""
        present = {
            row["name"]
            for row in self._execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        missing = REQUIRED_TABLES - present
        if missing:
            raise UnsupportedSchemaError(
                "the 1Password database is missing table(s) "
                f"{', '.join(sorted(missing))}. It has {', '.join(sorted(present))}. "
                "1Password has most likely changed its local schema again."
            )
        for table, expected in REQUIRED_COLUMNS.items():
            columns = {
                row["name"] for row in self._execute(f"PRAGMA table_info({table})")
            }
            absent = expected - columns
            if absent:
                raise UnsupportedSchemaError(
                    f"table {table} is missing column(s) {', '.join(sorted(absent))}; "
                    f"it has {', '.join(sorted(columns))}"
                )

    def data_version(self) -> int:
        """Changes whenever another connection commits.

        This is how the daemon notices 1Password has synchronised underneath it,
        without polling file sizes or racing the WAL.
        """
        return self._execute("PRAGMA data_version").fetchone()[0]

    def fingerprint(self) -> tuple[int, int, int]:
        info = self.database_path.stat()
        return (info.st_ino, info.st_size, self.data_version())

    # -- reads ---------------------------------------------------------------

    @staticmethod
    def _explode(row: sqlite3.Row, blob_column: str = "data") -> dict:
        """Flatten a row's JSON payload up into the row itself.

        Callers never see a blob: `items` comes back with `overview` and
        `details` as dicts, ready for the keyring.
        """
        exploded = {key: row[key] for key in row.keys() if key != blob_column}
        payload = row[blob_column]
        if payload is not None:
            parsed = json.loads(payload)
            if isinstance(parsed, dict):
                exploded.update(parsed)
        return exploded

    def get_accounts(self) -> list[dict]:
        return [
            self._explode(row)
            for row in self._execute("SELECT account_uuid, data FROM accounts")
        ]

    def get_account(self, account_uuid: str) -> dict | None:
        row = self._execute(
            "SELECT account_uuid, data FROM accounts WHERE account_uuid = ?", (account_uuid,)
        ).fetchone()
        return self._explode(row) if row else None

    def get_keysets(self, account_uuid: str) -> list[dict]:
        """Every keyset of an account, root and rotated alike.

        The caller resolves them by fixed point; ordering here would be a lie,
        since nothing in the row says which keyset wraps which.
        """
        return [
            self._explode(row)
            for row in self._execute(
                "SELECT key_name, data FROM objects_associated "
                "WHERE type = ? AND account_uuid = ?",
                (TYPE_KEYSET, account_uuid),
            )
        ]

    def get_vaults(self, account_uuid: str | None = None) -> list[dict]:
        if account_uuid is None:
            cursor = self._execute(
                "SELECT account_uuid, vault_uuid, data FROM vaults"
            )
        else:
            cursor = self._execute(
                "SELECT account_uuid, vault_uuid, data FROM vaults WHERE account_uuid = ?",
                (account_uuid,),
            )
        return [self._explode(row) for row in cursor]

    def get_item(self, item_uuid: str, account_uuid: str | None = None) -> dict | None:
        if account_uuid is None:
            row = self._execute(
                "SELECT account_uuid, vault_uuid, item_uuid, version, data FROM items "
                "WHERE item_uuid = ?",
                (item_uuid,),
            ).fetchone()
        else:
            row = self._execute(
                "SELECT account_uuid, vault_uuid, item_uuid, version, data FROM items "
                "WHERE item_uuid = ? AND account_uuid = ?",
                (item_uuid, account_uuid),
            ).fetchone()
        return self._explode(row) if row else None

    def iter_items(
        self,
        account_uuids: list[str] | None = None,
        vault_uuids: list[str] | None = None,
        include_archived: bool = False,
        include_system: bool = False,
    ) -> Iterator[dict]:
        """Stream items, trashed ones excluded by default.

        `state` lives inside the JSON payload rather than in a column, so the
        filter uses `json_extract`. That is available here -- measured on SQLite
        3.51 -- and pushing it down avoids parsing thousands of rows only to
        discard a third of them.
        """
        clauses = []
        params: list[object] = []
        if account_uuids:
            clauses.append(f"account_uuid IN ({','.join('?' * len(account_uuids))})")
            params.extend(account_uuids)
        if vault_uuids:
            clauses.append(f"vault_uuid IN ({','.join('?' * len(vault_uuids))})")
            params.extend(vault_uuids)
        if not include_archived:
            clauses.append("json_extract(data, '$.state') = ?")
            params.append(STATE_ACTIVE)
        if not include_system and SYSTEM_CATEGORY_UUIDS:
            placeholders = ",".join("?" * len(SYSTEM_CATEGORY_UUIDS))
            clauses.append(f"json_extract(data, '$.category_uuid') NOT IN ({placeholders})")
            params.extend(sorted(SYSTEM_CATEGORY_UUIDS))

        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        cursor = self._execute(
            "SELECT account_uuid, vault_uuid, item_uuid, version, data FROM items" + where,
            params,
        )
        for row in cursor:
            yield self._explode(row)

    def count_items(self, **kwargs) -> int:
        return sum(1 for _ in self.iter_items(**kwargs))
