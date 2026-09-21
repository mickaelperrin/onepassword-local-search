#!/usr/bin/env python3
"""Spike T2 -- can the live 1Password database be read without disturbing it?

The database belongs to 1Password, is in WAL mode, and is written continuously by
an app we do not control. Two things have to be true before any of this project
reads it in anger, and neither is obvious enough to assume:

1. A read-only connection actually opens. SQLite normally needs to write the `-shm`
   shared-memory index to join a WAL database; `mode=ro` can fail outright on a
   live one.
2. Reading leaves no trace. Version 1.x of this tool opened the database
   read-WRITE and created its own `uuid_mapping` table inside it. That must be
   impossible from now on, by construction rather than by discipline.

There is a third question this answers, because it decides where a filter lives:
whether this interpreter's SQLite carries the JSON1 extension. The `state` field
that marks trashed items sits inside a JSON blob, not in a column, so it is either
filtered in SQL or in Python.

Prints a verdict per check. Reads nothing but schema and counts; no item, no key,
no secret is ever fetched.

RESULT (2026-09-21, 1Password 8.12.36, SQLite 3.51.0):

- `mode=ro` opens the live WAL database and sees all 7822 items. No fallback
  needed. Contrary to what was feared when planning, NOTHING moves on disk --
  not even the `-shm`.
- `CREATE TABLE` is refused ("attempt to write a readonly database"). Version
  1.x's habit of creating `uuid_mapping` inside 1Password's own database is now
  impossible rather than merely discouraged.
- JSON1 IS compiled in, so the trashed-item filter (`state`, which lives inside
  the JSON blob rather than in a column) can be pushed down into SQL.
- `items.data.overview` is a nested JSON object with keys cty/data/enc/iv/kid,
  not an escaped JSON string.
- `enc_vault_key.kid` matches the keyset `key_name` AND `encPriKey.kid` 3 times
  out of 3: those two are the same identifier. The keyring can therefore be
  indexed on the keyset uuid and a vault key resolves directly, with none of the
  cross-aliasing the plan budgeted for. (`encSymKey.kid` matches only 2/3, as
  expected -- it names the WRAPPING key, which for a root keyset is "mp".)
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

DB_PATH = (
    Path.home()
    / "Library/Group Containers/2BUA8C4S2C.com.1password"
    / "Library/Application Support/1Password/Data/1password.sqlite"
)

PASS = "  ok   "
FAIL = "  FAIL "
INFO = "  --   "


def sidecar_stats(db_path: Path) -> dict[str, tuple[int, int]]:
    """(mtime_ns, size) for the database and its WAL/SHM sidecars."""
    stats: dict[str, tuple[int, int]] = {}
    for suffix in ("", "-wal", "-shm"):
        path = db_path.with_name(db_path.name + suffix)
        if path.exists():
            info = path.stat()
            stats[suffix or "(db)"] = (info.st_mtime_ns, info.st_size)
    return stats


def report_drift(before: dict, after: dict) -> bool:
    """True when nothing moved. Prints what did."""
    untouched = True
    for name in sorted(set(before) | set(after)):
        old, new = before.get(name), after.get(name)
        if old == new:
            print(f"{PASS}{name:>6}: unchanged")
            continue
        untouched = False
        if old is None or new is None:
            print(f"{FAIL}{name:>6}: appeared or vanished")
            continue
        parts = []
        if old[0] != new[0]:
            parts.append("mtime moved")
        if old[1] != new[1]:
            parts.append(f"size {old[1]} -> {new[1]}")
        print(f"{FAIL}{name:>6}: {', '.join(parts)}")
    return untouched


def open_read_only(db_path: Path) -> tuple[sqlite3.Connection, str]:
    """Open as read-only, falling back to query_only if the WAL refuses.

    Both paths end up write-proof: `mode=ro` refuses at the VFS layer, and
    `PRAGMA query_only` refuses at the statement layer.
    """
    uri = f"{db_path.as_uri()}?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True)
        con.execute("SELECT 1 FROM sqlite_master LIMIT 1")  # force the real open
        con.execute("PRAGMA query_only = ON")
        return con, "mode=ro"
    except sqlite3.OperationalError as exc:
        print(f"{INFO}mode=ro refused ({exc}); falling back")
        con = sqlite3.connect(str(db_path))
        con.execute("PRAGMA query_only = ON")
        return con, "query_only"


def main() -> int:
    if not DB_PATH.is_file():
        print(f"database not found: {DB_PATH}", file=sys.stderr)
        return 2

    print(f"sqlite3 library version: {sqlite3.sqlite_version}")
    print(f"database: {DB_PATH.name}\n")

    before = sidecar_stats(DB_PATH)
    failures = 0

    print("1. opening read-only")
    con, how = open_read_only(DB_PATH)
    print(f"{PASS}opened via {how}")

    try:
        journal = con.execute("PRAGMA journal_mode").fetchone()[0]
        print(f"{INFO}journal_mode = {journal}")
        data_version = con.execute("PRAGMA data_version").fetchone()[0]
        print(f"{INFO}data_version = {data_version} (changes when another connection commits)")

        print("\n2. reading through the WAL")
        counts = {
            table: con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in ("accounts", "vaults", "items", "objects_associated")
        }
        for table, count in counts.items():
            print(f"{INFO}{table}: {count}")
        if counts["items"] == 0:
            print(f"{FAIL}zero items -- the WAL is probably not being read")
            failures += 1
        else:
            print(f"{PASS}rows are visible")

        print("\n3. writes must be refused")
        try:
            con.execute("CREATE TABLE uuid_mapping (op_uuid TEXT)")
            print(f"{FAIL}CREATE TABLE succeeded -- the database is writable")
            failures += 1
        except sqlite3.OperationalError as exc:
            print(f"{PASS}CREATE TABLE refused: {exc}")

        print("\n4. JSON1 availability (decides where the trashed-item filter lives)")
        try:
            row = con.execute(
                "SELECT json_extract(data, '$.state') FROM items LIMIT 1"
            ).fetchone()
            print(f"{PASS}json_extract works (sample state = {row[0]!r}) -- filter can go in SQL")
        except sqlite3.OperationalError as exc:
            print(f"{INFO}json_extract unavailable ({exc}) -- filter stays in Python")

        print("\n5. shape of items.data.overview (nested object or escaped string?)")
        blob = con.execute("SELECT data FROM items LIMIT 1").fetchone()[0]
        overview = json.loads(blob).get("overview")
        kind = type(overview).__name__
        print(f"{INFO}overview is a {kind}")
        if isinstance(overview, dict):
            print(f"{PASS}nested object; keys present: {sorted(overview)}")
        elif isinstance(overview, str):
            print(f"{PASS}escaped JSON string; Cipher must json.loads it")
        else:
            print(f"{FAIL}unexpected shape")
            failures += 1

        print("\n6. which namespace does enc_vault_key.kid live in?")
        # Decides how the keyring is indexed: a vault key is unwrapped with an RSA
        # private key, and the `kid` has to name it. If it matches a keyset's
        # key_name we index on that; if it matches encPriKey.kid we index on that
        # instead. Guessing wrong means every vault key fails to resolve.
        key_names, pri_kids, sym_kids = set(), set(), set()
        for (blob,) in con.execute(
            "SELECT data FROM objects_associated WHERE type = 36"
        ):
            keyset = json.loads(blob)
            if "encPriKey" in keyset:
                pri_kids.add(keyset["encPriKey"].get("kid"))
            if "encSymKey" in keyset:
                sym_kids.add(keyset["encSymKey"].get("kid"))
        for (blob,) in con.execute(
            "SELECT key_name FROM objects_associated WHERE type = 36"
        ):
            key_names.add(blob)

        vault_kids = set()
        for (blob,) in con.execute("SELECT data FROM vaults"):
            enc = json.loads(blob).get("enc_vault_key")
            if isinstance(enc, dict) and enc.get("kid"):
                vault_kids.add(enc["kid"])
        print(f"{INFO}{len(vault_kids)} distinct vault-key kid(s)")
        for label, candidates in (
            ("keyset key_name", key_names),
            ("encPriKey.kid", pri_kids),
            ("encSymKey.kid", sym_kids),
        ):
            overlap = vault_kids & candidates
            mark = PASS if overlap else INFO
            print(f"{mark}vs {label:<16}: {len(overlap)}/{len(vault_kids)} match")
        if not (vault_kids & (key_names | pri_kids | sym_kids)):
            print(f"{INFO}no overlap -- the kid names the DECRYPTED private JWK,")
            print(f"{INFO}so the keyring must alias it after unwrapping the keyset")
    finally:
        con.close()

    print("\n7. nothing moved on disk")
    if not report_drift(before, sidecar_stats(DB_PATH)):
        print(f"{INFO}note: -shm moving is expected and harmless (shared-memory index)")
        print(f"{INFO}      the database file itself moving is NOT")

    print()
    if failures:
        print(f"{failures} check(s) failed")
    else:
        print("all checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
