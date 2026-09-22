"""Tests for read-only access to the 1Password database.

The first test in here is the one that matters most, and it is the one nobody
wrote in 2022: version 1.x opened 1Password's own database read-write and created
a table inside it. That is now impossible rather than merely discouraged, and this
suite is what keeps it impossible.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
import threading

import pytest

from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.services.StorageService import (
    TYPE_KEYSET,
    StorageService,
    UnsupportedSchemaError,
)


@pytest.fixture
def storage(fixture_db):
    service = StorageService(str(fixture_db.path))
    yield service
    service.close()


class TestReadOnly:
    def test_writes_are_refused(self, storage):
        """The regression guard for the original sin of version 1.x."""
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            storage.connection.execute("CREATE TABLE uuid_mapping (op_uuid TEXT)")

    def test_updates_are_refused(self, storage):
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            storage.connection.execute("UPDATE items SET version = 99")

    def test_a_full_scan_leaves_the_file_byte_identical(self, fixture_db, storage):
        before = hashlib.sha256(fixture_db.path.read_bytes()).hexdigest()
        list(storage.iter_items())
        storage.get_vaults()
        storage.get_accounts()
        assert hashlib.sha256(fixture_db.path.read_bytes()).hexdigest() == before

    def test_no_transaction_is_left_open(self, storage):
        """A reader holding a transaction stops 1Password checkpointing its WAL,
        which the user experiences as 1Password getting slower."""
        list(storage.iter_items())
        assert storage.connection.in_transaction is False


class TestSurvivingAWalReset:
    """1Password checkpoints and resets its WAL underneath us.

    A connection opened `mode=ro` cannot maintain the `-shm` index that joins a WAL,
    so a reset leaves it reading bytes that are no longer a database. It surfaced on
    the live database as `file is not a database` from a daemon that had been serving
    correctly two minutes earlier, on a file a fresh connection read perfectly.

    The daemon holds one connection for its whole lifetime, so it is the caller that
    meets this; a CLI invocation exits long before.
    """

    def test_a_dead_connection_is_reopened_and_the_read_succeeds(self, storage):
        storage.connection.close()

        assert len(storage.get_accounts()) > 0

    def test_the_reopened_connection_is_still_read_only(self, storage):
        storage.connection.close()
        storage.get_accounts()

        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            storage.connection.execute("CREATE TABLE uuid_mapping (op_uuid TEXT)")

    def test_a_refused_write_is_not_retried(self, storage):
        """Reopening would not make a write succeed, and must not: refusing is the point.

        Without this guard every rejected write would silently cost a reconnection.
        """
        before = storage.connection

        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            storage._execute("CREATE TABLE uuid_mapping (op_uuid TEXT)")

        assert storage.connection is before


#: Run in a child process on purpose. The failure this guards against is not an
#: exception but a segfault inside libsqlite3, and a segfault in the test runner's own
#: process would take the whole suite down with it instead of failing one test.
CONCURRENT_RECONNECTS = r"""
import sys, threading
from onepassword_local_search.services.StorageService import StorageService

storage = StorageService(sys.argv[1])
failures = []

def worker():
    try:
        for i in range(400):
            storage.get_accounts()
            storage.get_vaults()
            if i % 5 == 0:
                storage._reconnect()
    except Exception as error:
        failures.append(repr(error))

threads = [threading.Thread(target=worker) for _ in range(4)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
print(len(failures), failures[:3])
sys.exit(1 if failures else 0)
"""


class TestConcurrentThreads:
    """The daemon serves each request on an `asyncio.to_thread` worker.

    With one connection shared by every worker, a reconnection triggered on one
    thread closed the connection another thread was in the middle of stepping. On
    the live daemon that was a SIGSEGV at 0x50 in `sqlite3_step`, 42 seconds after
    a wake from sleep -- when 1Password resynchronises hard and Raycast mounts with
    `status` and `items` in flight at once. The process died, launchd restarted it
    without keys, and it came back locked.
    """

    def test_a_reconnection_on_one_thread_never_breaks_a_read_on_another(self, fixture_db):
        result = subprocess.run(
            [sys.executable, "-c", CONCURRENT_RECONNECTS, str(fixture_db.path)],
            capture_output=True,
            text=True,
            timeout=120,
        )

        killed = f" (killed by signal {-result.returncode})" if result.returncode < 0 else ""
        assert result.returncode == 0, (
            f"exit {result.returncode}{killed}\n"
            f"stdout: {result.stdout}\n"
            f"stderr: {result.stderr[-1500:]}"
        )


class TestCheckpointsAreNeverPinned:
    """AC-06: the daemon must never stop 1Password from checkpointing its WAL.

    A reader that keeps a snapshot open stops a checkpoint from reaching the end of
    the WAL, so the WAL grows without bound -- which the user experiences as 1Password
    getting slower. Since every request thread now keeps its own connection, the
    question is whether idle per-thread connections pin anything. A writer here plays
    1Password: it commits, then asks for a TRUNCATE checkpoint, which reports `busy`
    whenever any reader still holds a snapshot.
    """

    @pytest.fixture
    def live_copy(self, fixture_db, tmp_path):
        """A WAL-mode copy, so 1Password's writer can be played without touching the
        session fixture every other test reads."""
        path = tmp_path / fixture_db.path.name
        shutil.copy(fixture_db.path, path)
        # A short busy timeout: a pinned checkpoint must report busy, not wait on it.
        writer = sqlite3.connect(path, timeout=0.1, isolation_level=None)
        writer.execute("PRAGMA journal_mode = WAL")
        writer.execute("CREATE TABLE churn (n INTEGER)")
        yield path, writer
        writer.close()

    @staticmethod
    def _sync_and_checkpoint(writer) -> int:
        """Commit like 1Password does, then checkpoint. Returns SQLite's `busy` flag."""
        for n in range(50):
            writer.execute("INSERT INTO churn VALUES (?)", (n,))
        busy, _log, _checkpointed = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        return busy

    def test_a_pinned_snapshot_is_detected(self, live_copy):
        """The negative control. Without it, a `busy == 0` below would prove nothing:
        the method has to be shown able to see a pinned snapshot before its silence
        can mean there is none."""
        path, writer = live_copy
        storage = StorageService(str(path))
        suspended = storage.iter_items()
        next(suspended)

        assert self._sync_and_checkpoint(writer) == 1

        suspended.close()
        assert self._sync_and_checkpoint(writer) == 0
        storage.close()

    def test_idle_connections_on_every_thread_pin_nothing(self, live_copy):
        path, writer = live_copy
        storage = StorageService(str(path))

        def serve_a_request():
            storage.get_accounts()
            storage.get_vaults()
            list(storage.iter_items())

        threads = [threading.Thread(target=serve_a_request) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        # Five connections now exist -- one per thread plus the constructor's -- and all
        # of them stay open, which is the new situation this test exists for.
        assert len(storage._connections) == 5

        assert self._sync_and_checkpoint(writer) == 0
        assert path.with_name(path.name + "-wal").stat().st_size == 0
        storage.close()

    def test_an_abandoned_stream_does_not_pin_the_wal(self, live_copy):
        path, writer = live_copy
        storage = StorageService(str(path))

        next(storage.iter_items())

        assert self._sync_and_checkpoint(writer) == 0
        storage.close()


class TestSchemaGuard:
    def test_a_supported_schema_passes(self, storage):
        storage.assert_schema()

    def test_a_missing_table_is_named(self, tmp_path):
        """The 2023 breakage surfaced as `no such table: account_objects` from deep
        inside a query. It should surface here, saying what differs."""
        path = tmp_path / "mangled.sqlite"
        con = sqlite3.connect(str(path))
        con.executescript(
            "CREATE TABLE accounts (account_uuid TEXT, data BLOB);"
            "CREATE TABLE vaults (account_uuid TEXT, vault_uuid TEXT, data BLOB);"
        )
        con.commit()
        con.close()

        service = StorageService(str(path))
        try:
            with pytest.raises(UnsupportedSchemaError) as caught:
                service.assert_schema()
            assert "items" in str(caught.value)
            assert "objects_associated" in str(caught.value)
        finally:
            service.close()

    def test_a_missing_column_is_named(self, tmp_path):
        path = tmp_path / "short-columns.sqlite"
        con = sqlite3.connect(str(path))
        con.executescript(
            "CREATE TABLE accounts (account_uuid TEXT, data BLOB);"
            "CREATE TABLE vaults (account_uuid TEXT, vault_uuid TEXT, data BLOB);"
            "CREATE TABLE items (account_uuid TEXT, data BLOB);"
            "CREATE TABLE objects_associated (type INT, account_uuid TEXT, key_name TEXT, data BLOB);"
        )
        con.commit()
        con.close()

        service = StorageService(str(path))
        try:
            with pytest.raises(UnsupportedSchemaError, match="item_uuid"):
                service.assert_schema()
        finally:
            service.close()

    def test_a_missing_database_is_reported_clearly(self, tmp_path):
        with pytest.raises(ManagedException, match="not found"):
            StorageService(str(tmp_path / "absent.sqlite"))


class TestReads:
    def test_accounts_are_flattened(self, fixture_db, storage):
        accounts = storage.get_accounts()
        assert len(accounts) == len(fixture_db.accounts)
        by_uuid = {a["account_uuid"]: a for a in accounts}
        for spec in fixture_db.accounts:
            # The payload is lifted out of the blob, so callers never see JSON.
            assert by_uuid[spec.account_uuid]["user_email"] == spec.email

    def test_an_unknown_account_is_none(self, storage):
        assert storage.get_account("NOSUCHACCOUNT") is None

    def test_keysets_come_back_with_their_name(self, fixture_db, storage):
        for spec in fixture_db.accounts:
            keysets = storage.get_keysets(spec.account_uuid)
            assert keysets
            assert all("key_name" in ks and "encSymKey" in ks for ks in keysets)
            roots = [ks for ks in keysets if ks["encryptedBy"] == "mp"]
            assert len(roots) == 1, "an account has exactly one root keyset"

    def test_vaults_can_be_scoped_to_one_account(self, fixture_db, storage):
        everything = storage.get_vaults()
        assert len(everything) == len(fixture_db.vaults)
        for spec in fixture_db.accounts:
            scoped = storage.get_vaults(spec.account_uuid)
            assert {v["vault_uuid"] for v in scoped} == {
                uuid_
                for uuid_, vault in fixture_db.vaults.items()
                if vault["account_uuid"] == spec.account_uuid
            }

    def test_get_item_finds_by_uuid_alone(self, fixture_db, storage):
        item_uuid = next(iter(fixture_db.items))
        item = storage.get_item(item_uuid)
        assert item is not None
        assert item["item_uuid"] == item_uuid
        # overview and details arrive as dicts, ready for the keyring
        assert isinstance(item["overview"], dict)
        assert isinstance(item["details"], dict)

    def test_get_item_can_be_scoped_to_an_account(self, fixture_db, storage):
        item_uuid, expected = next(iter(fixture_db.items.items()))
        other = next(
            a.account_uuid
            for a in fixture_db.accounts
            if a.account_uuid != expected["account_uuid"]
        )
        assert storage.get_item(item_uuid, account_uuid=other) is None

    def test_an_unknown_item_is_none(self, storage):
        assert storage.get_item("nosuchitem") is None


class TestItemFiltering:
    def test_trashed_items_are_excluded_by_default(self, fixture_db, storage):
        """A deleted item resurfacing is a failure of trust, not of performance."""
        returned = {item["item_uuid"] for item in storage.iter_items()}
        archived = {uuid_ for uuid_, i in fixture_db.items.items() if i["state"] != 0}
        assert archived, "the fixture must contain archived items"
        assert not (returned & archived)

    def test_archived_items_can_be_asked_for(self, fixture_db, storage):
        returned = {item["item_uuid"] for item in storage.iter_items(include_archived=True)}
        assert returned == set(fixture_db.items)

    def test_items_can_be_scoped_to_accounts(self, fixture_db, storage):
        spec = fixture_db.accounts[0]
        for item in storage.iter_items(account_uuids=[spec.account_uuid]):
            assert item["account_uuid"] == spec.account_uuid

    def test_items_can_be_scoped_to_vaults(self, fixture_db, storage):
        vault_uuid = next(iter(fixture_db.vaults))
        for item in storage.iter_items(vault_uuids=[vault_uuid]):
            assert item["vault_uuid"] == vault_uuid

    def test_count_matches_iteration(self, storage):
        assert storage.count_items() == len(list(storage.iter_items()))


class TestQueryParameterisation:
    def test_a_quote_in_an_identifier_is_not_interpolated(self, storage):
        """Version 1.x built all fourteen queries with `%`. An apostrophe in a
        value was a real bug there, and an injection in principle."""
        assert storage.get_item("' OR 1=1 --") is None
        assert storage.get_account("'; DROP TABLE items; --") is None
        assert storage.get_keysets("'; DROP TABLE items; --") == []
        # The table is still there.
        assert storage.count_items() > 0


class TestChangeDetection:
    def test_data_version_is_readable(self, storage):
        assert isinstance(storage.data_version(), int)

    def test_fingerprint_is_stable_while_nothing_changes(self, storage):
        assert storage.fingerprint() == storage.fingerprint()

    def test_fingerprint_moves_when_the_database_changes(self, fixture_db, storage):
        """This is what tells the daemon 1Password has synchronised underneath it."""
        before = storage.fingerprint()
        writer = sqlite3.connect(str(fixture_db.path))
        try:
            writer.execute(
                "INSERT INTO config (name, value) VALUES (?, ?)", ("probe", "1")
            )
            writer.commit()
        finally:
            writer.close()
        assert storage.fingerprint() != before
        # leave the fixture as we found it, it is session-scoped
        cleaner = sqlite3.connect(str(fixture_db.path))
        cleaner.execute("DELETE FROM config WHERE name = 'probe'")
        cleaner.commit()
        cleaner.close()


class TestKeysetConstant:
    def test_type_keyset_matches_the_factory(self, fixture_db, storage):
        """If these drift apart the fixture silently stops testing anything."""
        rows = storage.connection.execute(
            "SELECT DISTINCT type FROM objects_associated"
        ).fetchall()
        assert [row[0] for row in rows] == [TYPE_KEYSET]
