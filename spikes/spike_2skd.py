#!/usr/bin/env python3
"""Spike T1 -- can the Master Unlock Key be re-derived locally?

This is the go/no-go for the whole op-local revival. Since `op` 2.x stopped
exporting OP_SESSION_*, the only remaining way to reach the decryption keys is to
recompute the MUK from the master password and the Secret Key, the way 1Password
itself does when you type your password (Two-Secret Key Derivation).

    salt = HKDF-SHA256(ikm=b64url(p2s), salt=email, info=alg, L=32)
    k1   = PBKDF2-HMAC-SHA256(NFKD(master password), salt, p2c, 32)
    k2   = HKDF-SHA256(ikm=secret key data, salt=account id, info=version, L=32)
    MUK  = k1 XOR k2

The white paper fixes the shape but leaves several encoding details unstated, so
this script sweeps the plausible variants instead of making the operator guess one
at a time. The oracle is free and decisive: a wrong MUK fails the AES-GCM
authentication tag of the account's `encSymKey`, which is a 128-bit proof.

Output is deliberately barren -- `OK <account_uuid>` or `MISMATCH <account_uuid>`,
plus the name of the variant that worked. It never prints a secret and never
writes one to disk.

RESULT (2026-09-21, 1Password 8.12.36, two accounts): both authenticate on the
first variant tried --

    email  = strip() then lower(), UTF-8
    secret = the 26 characters after the account id, hyphens removed, uppercase,
             as ASCII bytes (NOT base32-decoded)
    k2     = HKDF(ikm=secret data, salt=account id, info="A3")

That is the combination `crypto/kdf.py` implements. The sweep is kept because it
is what turns a future failure into a five-second answer rather than a blind hunt:
if 1Password changes an encoding, run this and read which variant moved.

Also established: the two accounts have DIFFERENT master passwords. Unlocking is
therefore per-account, never a single global prompt.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import sys
import unicodedata
from dataclasses import dataclass
from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KEYSET_OBJECT_TYPE = 36
EXPECTED_ALG = "PBES2g-HS256"

DB_PATH = (
    Path.home()
    / "Library/Group Containers/2BUA8C4S2C.com.1password"
    / "Library/Application Support/1Password/Data/1password.sqlite"
)
OP_CONFIG_PATHS = (Path.home() / ".config/op/config", Path.home() / ".op/config")


def b64u(value: str) -> bytes:
    """Decode 1Password's unpadded base64url."""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def pbkdf2(password: bytes, salt: bytes, iterations: int, length: int = 32) -> bytes:
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=length, salt=salt, iterations=iterations
    ).derive(password)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


@dataclass(frozen=True)
class SecretKey:
    """A Secret Key, split the way the derivation needs it: A3-XXXXXX-<26 chars>."""

    version: str
    account_id: str
    data: str

    @classmethod
    def parse(cls, raw: str) -> "SecretKey":
        compact = raw.upper().replace("-", "").replace(" ", "")
        if len(compact) != 34:
            raise ValueError(f"expected 34 characters after cleanup, got {len(compact)}")
        if not compact.startswith("A3"):
            raise ValueError("expected an A3-format Secret Key")
        return cls(version=compact[:2], account_id=compact[2:8], data=compact[8:])

    def __repr__(self) -> str:  # never leak the key into a traceback
        return "<SecretKey A3-XXXXXX-...>"


@dataclass
class Account:
    account_uuid: str
    email: str
    secret_key: SecretKey
    enc_sym_key: dict


def load_op_config() -> dict[str, str]:
    """Map account identifiers to their Secret Key, from the op CLI config.

    Both config locations are read, newest last, because ~/.config/op/config can be
    years stale while ~/.op/config is current -- the reverse of the lookup order the
    library uses today. Every identifier an entry carries becomes a key, so the
    caller can match on whichever one the database exposes.
    """
    found: dict[str, str] = {}
    for path in sorted(
        (p for p in OP_CONFIG_PATHS if p.is_file()), key=lambda p: p.stat().st_mtime
    ):
        try:
            payload = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: cannot read {path}: {exc}", file=sys.stderr)
            continue
        for entry in payload.get("accounts", []):
            key = entry.get("accountKey")
            if not key:
                continue
            for identifier in (entry.get("accountUUID"), entry.get("userUUID")):
                if identifier:
                    found[identifier] = key
    return found


def load_accounts(db_path: Path) -> list[Account]:
    """Read every account that still carries a root (`mp`) keyset."""
    uri = f"{db_path.as_uri()}?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        con.execute("PRAGMA query_only = ON")
        emails: dict[str, tuple[str, str]] = {}
        for account_uuid, blob in con.execute("SELECT account_uuid, data FROM accounts"):
            data = json.loads(blob)
            emails[account_uuid] = (data.get("user_email", ""), data.get("user_uuid", ""))

        secret_keys = load_op_config()
        accounts: list[Account] = []
        rows = con.execute(
            "SELECT account_uuid, data FROM objects_associated WHERE type = ?",
            (KEYSET_OBJECT_TYPE,),
        )
        for account_uuid, blob in rows:
            keyset = json.loads(blob)
            if keyset.get("encryptedBy") != "mp":
                continue
            email, user_uuid = emails.get(account_uuid, ("", ""))
            raw_key = secret_keys.get(account_uuid) or secret_keys.get(user_uuid)
            if not raw_key:
                print(
                    f"skip {account_uuid}: no Secret Key in the op config", file=sys.stderr
                )
                continue
            accounts.append(
                Account(
                    account_uuid=account_uuid,
                    email=email,
                    secret_key=SecretKey.parse(raw_key),
                    enc_sym_key=keyset["encSymKey"],
                )
            )
        return accounts
    finally:
        con.close()


# Each variant names one unstated encoding detail. The first that authenticates wins.
EMAIL_VARIANTS = {
    "lower-strip": lambda e: e.strip().lower().encode("utf-8"),
    "raw": lambda e: e.encode("utf-8"),
}
SECRET_DATA_VARIANTS = {
    "ascii-upper": lambda sk: sk.data.encode("ascii"),
    "ascii-lower": lambda sk: sk.data.lower().encode("ascii"),
}
K2_VARIANTS = {
    "salt=account-id,info=version": lambda sk, ikm: hkdf(
        ikm, sk.account_id.encode("ascii"), sk.version.encode("ascii")
    ),
    "salt=version,info=account-id": lambda sk, ikm: hkdf(
        ikm, sk.version.encode("ascii"), sk.account_id.encode("ascii")
    ),
}


def try_account(account: Account, password: str) -> str | None:
    """Return the name of the variant that authenticates, or None."""
    header = account.enc_sym_key
    alg = header.get("alg")
    p2c = header.get("p2c")
    p2s = header.get("p2s")
    if alg != EXPECTED_ALG:
        print(f"  unsupported KDF algorithm: {alg!r}", file=sys.stderr)
        return None
    if not isinstance(p2c, int) or not 10_000 <= p2c <= 10_000_000:
        print(f"  iteration count out of bounds: {p2c!r}", file=sys.stderr)
        return None

    normalized_password = unicodedata.normalize("NFKD", password).encode("utf-8")
    iv = b64u(header["iv"])
    ciphertext = b64u(header["data"])

    for email_name, email_fn in EMAIL_VARIANTS.items():
        salt = hkdf(b64u(p2s), email_fn(account.email), alg.encode("ascii"))
        k1 = pbkdf2(normalized_password, salt, p2c)
        for data_name, data_fn in SECRET_DATA_VARIANTS.items():
            ikm = data_fn(account.secret_key)
            for k2_name, k2_fn in K2_VARIANTS.items():
                muk = xor(k1, k2_fn(account.secret_key, ikm))
                try:
                    AESGCM(muk).decrypt(iv, ciphertext, None)
                except InvalidTag:
                    continue
                return f"email={email_name} secret={data_name} k2={k2_name}"
    return None


def main() -> int:
    if not DB_PATH.is_file():
        print(f"database not found: {DB_PATH}", file=sys.stderr)
        return 2
    try:
        accounts = load_accounts(DB_PATH)
    except sqlite3.Error as exc:
        print(f"cannot read the database: {exc}", file=sys.stderr)
        return 2
    if not accounts:
        print("no account with a root keyset and a known Secret Key", file=sys.stderr)
        return 2

    print(f"{len(accounts)} account(s) with a root keyset:")
    for account in accounts:
        print(f"  {account.account_uuid}  {account.email}")
    print()

    failures = 0
    remaining = list(accounts)
    while remaining:
        password = os.environ.pop("OP_LOCAL_SPIKE_PASSWORD", None) or getpass(
            f"Master password for {remaining[0].email}: "
        )
        if not password:
            print("aborted", file=sys.stderr)
            return 2
        still_locked = []
        for account in remaining:
            variant = try_account(account, password)
            if variant:
                print(f"OK       {account.account_uuid}  [{variant}]")
            else:
                still_locked.append(account)
        if len(still_locked) == len(remaining):
            for account in still_locked:
                print(f"MISMATCH {account.account_uuid}")
            failures = len(still_locked)
            break
        remaining = still_locked
        if remaining:
            print(f"\n{len(remaining)} account(s) use a different master password.\n")

    del password
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
