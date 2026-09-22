"""Build a synthetic 1Password 8 database, and the plaintext it should yield.

The database shipped with version 1.x is unusable: `B5.sqlite` is a 1Password 7
schema, the fixture loader points at a file that never existed, and `tests/config`
publishes a real account's Secret Key and Master Unlock Key in the clear. So the
harness is rebuilt rather than repaired, and it is built from nothing rather than
captured from a real account.

That choice buys three things. No real secret is ever committed. The suite is
reproducible from a seed. And the awkward cases can be manufactured -- a rotated
keyset, an orphan `kid`, a vault of a type this account cannot read, an archived
item, an item whose overview has no title -- where a real database contains them
rarely, late, or not at all.

The builder runs the real chain backwards: master password and Secret Key to a
MUK, a symmetric key and an RSA keypair per keyset, a key per vault, then the
items. It uses the project's own `crypto` package to do it, which is exactly why
`test_kdf.py` anchors on RFC vectors instead: a fixture can only prove the code
agrees with itself, so the non-circular check has to come from somewhere else.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from random import Random

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from onepassword_local_search.crypto.kdf import Pbes2Params, SecretKey, derive_muk
from onepassword_local_search.crypto.keyring import ENC_AES_GCM, ENC_RSA_OAEP, MASTER_KID
from onepassword_local_search.crypto.primitives import (
    b64u_encode,
    b64u_from_int,
    rsa_oaep_decrypt,  # noqa: F401  (imported for symmetry of the round trip)
)

KEYSET_OBJECT_TYPE = 36
CTY = "b5+jwk+json"

#: The real value, deliberately. The plan assumed a low count would be needed to
#: keep the suite fast; measurement says otherwise -- PBKDF2 at 100000 costs 24 ms,
#: while the fixture's real cost is RSA-2048 keygen. Using anything lower would
#: also collide with `kdf.MIN_ITERATIONS`, which exists to stop a weakened count
#: from being accepted, and a fixture that has to dodge a production guard is a
#: fixture that stops testing the production path.
FIXTURE_ITERATIONS = 100_000

SCHEMA = """
CREATE TABLE accounts (account_uuid TEXT PRIMARY KEY NOT NULL, data BLOB NOT NULL);
CREATE TABLE vaults (account_uuid TEXT, vault_uuid TEXT, data BLOB,
                     PRIMARY KEY (account_uuid, vault_uuid));
CREATE TABLE items (account_uuid TEXT, vault_uuid TEXT, item_uuid TEXT,
                    local_edit_count INTEGER, rejection_reason INTEGER, version INTEGER,
                    data BLOB, PRIMARY KEY (account_uuid, vault_uuid, item_uuid));
CREATE TABLE objects_associated (type INT, account_uuid TEXT, key_name TEXT, data BLOB,
                                 vault_uuid TEXT, item_uuid TEXT,
                                 PRIMARY KEY (type, account_uuid, key_name));
CREATE TABLE objects_unassociated (key_name TEXT, type INT, data BLOB,
                                   PRIMARY KEY (key_name, type));
CREATE TABLE config (name TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


@dataclass(frozen=True)
class AccountSpec:
    """One account's secrets. Fictional, and never anything a real account uses."""

    account_uuid: str
    email: str
    master_password: str
    secret_key: str
    #: "I" individual, "B" business. Decides what the built-in personal vault is
    #: called, so the fixture carries one of each.
    account_type: str = "I"


@dataclass(frozen=True)
class ExtraLogin:
    """A login placed on purpose in an account's personal vault.

    The case it exists for: one account keeping another account's master password,
    which is what lets unlocking the first unlock the second.
    """

    account_uuid: str
    title: str
    password: str


@dataclass(frozen=True)
class FixtureSpec:
    seed: int = 1
    accounts: tuple[AccountSpec, ...] = (
        AccountSpec(
            account_uuid="TESTACCOUNT0000000000000AA",
            email="alice@example.invalid",
            master_password="correct horse battery staple",
            secret_key="A3-ABCDEF-GHJKLM-NPQRS-TUVWX-YZ234-56789",
        ),
        AccountSpec(
            account_uuid="TESTACCOUNT0000000000000BB",
            email="bob@example.invalid",
            # Deliberately different: the two real accounts have different master
            # passwords, so unlocking must never assume a single shared one.
            master_password="another entirely different phrase",
            secret_key="A3-ZYXWVU-TSRQPN-MLKJH-GFDCB-98765-43222",
            account_type="B",
        ),
    )
    vaults_per_account: int = 3
    items_per_vault: int = 4
    #: Chained keysets exercise the fixed-point resolution and RSA-wrapped
    #: symmetric keys, which is how real rotated keysets are stored.
    rotated_keysets_per_account: int = 1
    #: Empty by default, so the shared fixture every other test uses is unchanged.
    extra_logins: tuple[ExtraLogin, ...] = ()


@dataclass
class FixtureManifest:
    """What the builder encrypted, so tests can assert on the plaintext."""

    path: Path
    accounts: tuple[AccountSpec, ...]
    #: item_uuid -> {"title", "vault_uuid", "account_uuid", "fields", "state"}
    items: dict[str, dict] = field(default_factory=dict)
    #: vault_uuid -> {"name", "type", "account_uuid", "readable"}
    vaults: dict[str, dict] = field(default_factory=dict)
    #: Vaults deliberately made unreadable, to prove they are skipped not fatal.
    orphan_vaults: list[str] = field(default_factory=list)

    def readable_items(self) -> dict[str, dict]:
        return {
            uuid_: item
            for uuid_, item in self.items.items()
            if self.vaults[item["vault_uuid"]]["readable"]
        }

    def active_items(self) -> dict[str, dict]:
        return {
            uuid_: item for uuid_, item in self.readable_items().items() if item["state"] == 0
        }


def _aes_encrypt(key: bytes, plaintext: bytes, kid: str) -> dict:
    iv = secrets.token_bytes(12)
    return {
        "kid": kid,
        "enc": ENC_AES_GCM,
        "cty": CTY,
        "iv": b64u_encode(iv),
        "data": b64u_encode(AESGCM(key).encrypt(iv, plaintext, None)),
    }


def _rsa_encrypt(public_key, plaintext: bytes, kid: str) -> dict:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    ciphertext = public_key.encrypt(
        plaintext,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )
    return {"kid": kid, "enc": ENC_RSA_OAEP, "cty": CTY, "data": b64u_encode(ciphertext)}


def _sym_jwk(kid: str, key: bytes) -> dict:
    return {
        "alg": ENC_AES_GCM,
        "ext": True,
        "k": b64u_encode(key),
        "key_ops": ["decrypt", "encrypt"],
        "kty": "oct",
        "kid": kid,
    }


def _rsa_jwk(kid: str, private_key: RSAPrivateKey) -> dict:
    numbers = private_key.private_numbers()
    public = numbers.public_numbers
    return {
        "alg": "RSA-OAEP",
        "ext": True,
        "kty": "RSA",
        "kid": kid,
        "n": b64u_from_int(public.n),
        "e": b64u_from_int(public.e),
        "d": b64u_from_int(numbers.d),
        "p": b64u_from_int(numbers.p),
        "q": b64u_from_int(numbers.q),
        "dp": b64u_from_int(numbers.dmp1),
        "dq": b64u_from_int(numbers.dmq1),
        "qi": b64u_from_int(numbers.iqmp),
    }


def _new_uuid(rng: Random) -> str:
    """26 characters of the alphabet 1Password uses for object ids."""
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    return "".join(rng.choice(alphabet) for _ in range(26))


def build(spec: FixtureSpec, out_path: Path) -> FixtureManifest:
    """Write a fixture database and return what it should decrypt to."""
    rng = Random(spec.seed)
    manifest = FixtureManifest(path=out_path, accounts=spec.accounts)

    if out_path.exists():
        out_path.unlink()
    con = sqlite3.connect(str(out_path))
    con.executescript(SCHEMA)

    for account in spec.accounts:
        _build_account(con, rng, spec, account, manifest)

    con.commit()
    con.close()
    return manifest


def _build_account(
    con: sqlite3.Connection,
    rng: Random,
    spec: FixtureSpec,
    account: AccountSpec,
    manifest: FixtureManifest,
) -> None:
    salt = secrets.token_bytes(16)
    params = Pbes2Params(
        alg="PBES2g-HS256", iterations=FIXTURE_ITERATIONS, salt=b64u_encode(salt)
    )
    muk = derive_muk(
        account.master_password, SecretKey.parse(account.secret_key), account.email, params
    )

    con.execute(
        "INSERT INTO accounts (account_uuid, data) VALUES (?, ?)",
        (
            account.account_uuid,
            json.dumps(
                {
                    "user_uuid": f"USER{account.account_uuid[4:]}",
                    "user_email": account.email,
                    "account_type": account.account_type,
                    "sign_in_url": "https://example.invalid",
                }
            ),
        ),
    )

    # Root keyset: its symmetric key is wrapped by the MUK, and it owns the RSA
    # keypair every other key is ultimately unwrapped with.
    root_kid = _new_uuid(rng)
    root_sym = secrets.token_bytes(32)
    root_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    enc_sym = _aes_encrypt(bytes(muk), json.dumps(_sym_jwk(root_kid, root_sym)).encode(), MASTER_KID)
    enc_sym.update({"alg": params.alg, "p2c": params.iterations, "p2s": params.salt})
    root_keyset = {
        "encryptedBy": MASTER_KID,
        "encSymKey": enc_sym,
        "encPriKey": _aes_encrypt(
            root_sym, json.dumps(_rsa_jwk(root_kid, root_rsa)).encode(), root_kid
        ),
        "sn": 1,
    }
    con.execute(
        "INSERT INTO objects_associated (type, account_uuid, key_name, data) VALUES (?, ?, ?, ?)",
        (KEYSET_OBJECT_TYPE, account.account_uuid, root_kid, json.dumps(root_keyset)),
    )

    # Rotated keysets are wrapped with RSA-OAEP under the previous keyset, exactly
    # as the real database stores them. Written in reverse order on purpose, so a
    # builder that resolved them in sequence rather than by fixed point would fail.
    chain_kid, chain_rsa = root_kid, root_rsa
    rotated: list[tuple[str, dict]] = []
    for generation in range(spec.rotated_keysets_per_account):
        new_kid = _new_uuid(rng)
        new_sym = secrets.token_bytes(32)
        new_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rotated.append(
            (
                new_kid,
                {
                    "encryptedBy": chain_kid,
                    "encSymKey": _rsa_encrypt(
                        chain_rsa.public_key(),
                        json.dumps(_sym_jwk(new_kid, new_sym)).encode(),
                        chain_kid,
                    ),
                    "encPriKey": _aes_encrypt(
                        new_sym, json.dumps(_rsa_jwk(new_kid, new_rsa)).encode(), new_kid
                    ),
                    "sn": generation + 2,
                },
            )
        )
        chain_kid, chain_rsa = new_kid, new_rsa

    for kid, keyset in reversed(rotated):
        con.execute(
            "INSERT INTO objects_associated (type, account_uuid, key_name, data) VALUES (?, ?, ?, ?)",
            (KEYSET_OBJECT_TYPE, account.account_uuid, kid, json.dumps(keyset)),
        )

    # Vaults. The last one is of type E and wrapped under a keypair nobody holds,
    # which is what an unshared vault looks like from here: skippable, not fatal.
    vault_types = ["P"] + ["U"] * (spec.vaults_per_account - 2) + ["E"]
    for index, vault_type in enumerate(vault_types):
        vault_uuid = _new_uuid(rng)
        vault_key = secrets.token_bytes(32)
        vault_kid = _new_uuid(rng)
        readable = vault_type != "E"

        if readable:
            wrapper, wrapper_kid = chain_rsa.public_key(), chain_kid
        else:
            stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            wrapper, wrapper_kid = stranger.public_key(), _new_uuid(rng)
            manifest.orphan_vaults.append(vault_uuid)

        con.execute(
            "INSERT INTO vaults (account_uuid, vault_uuid, data) VALUES (?, ?, ?)",
            (
                account.account_uuid,
                vault_uuid,
                json.dumps(
                    {
                        "vault_type": vault_type,
                        "enc_vault_key": _rsa_encrypt(
                            wrapper, json.dumps(_sym_jwk(vault_kid, vault_key)).encode(), wrapper_kid
                        ),
                        "enc_attrs": _aes_encrypt(
                            vault_key, json.dumps({"name": f"Vault {index}"}).encode(), vault_kid
                        ),
                    }
                ),
            ),
        )
        manifest.vaults[vault_uuid] = {
            "name": f"Vault {index}",
            "type": vault_type,
            "account_uuid": account.account_uuid,
            "readable": readable,
        }

        for position in range(spec.items_per_vault):
            _build_item(
                con, rng, account, vault_uuid, vault_key, vault_kid, position, manifest
            )
        if index == 0:  # the personal vault
            for extra in spec.extra_logins:
                if extra.account_uuid == account.account_uuid:
                    # Position 3: active, titled, not a favourite.
                    _build_item(
                        con, rng, account, vault_uuid, vault_key, vault_kid, 3, manifest,
                        title=extra.title, password=extra.password,
                    )


def _build_item(
    con: sqlite3.Connection,
    rng: Random,
    account: AccountSpec,
    vault_uuid: str,
    vault_key: bytes,
    vault_kid: str,
    position: int,
    manifest: FixtureManifest,
    title: str | None = None,
    password: str | None = None,
) -> None:
    item_uuid = _new_uuid(rng)
    chosen_title, chosen_password = title, password

    # Position 0 is archived, and position 1 has no title at all -- the shape that
    # broke version 1.x in commit 5e33023.
    state = 1 if position == 0 else 0
    has_title = position != 1
    title = chosen_title or (f"Item {position} in {vault_uuid[:6]}" if has_title else None)

    overview = {"url": f"https://example.invalid/{position}", "ainfo": f"user{position}"}
    if has_title:
        overview["title"] = title

    password = chosen_password or f"password-{position}-{rng.randrange(10**6):06d}"
    details = {
        "fields": [
            {"designation": "username", "name": "username", "value": f"user{position}"},
            {"designation": "password", "name": "password", "value": password},
        ],
        "sections": [
            {
                "title": "Extra",
                "name": "extra",
                "fields": [{"t": "note", "v": f"note {position}", "k": "string"}],
            }
        ],
    }

    con.execute(
        "INSERT INTO items (account_uuid, vault_uuid, item_uuid, local_edit_count,"
        " rejection_reason, version, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            account.account_uuid,
            vault_uuid,
            item_uuid,
            0,
            None,
            1,
            json.dumps(
                {
                    "category_uuid": "001",
                    "created_at": 1_700_000_000,
                    "updated_at": 1_700_000_100,
                    "state": state,
                    "is_favorite": position == 2,
                    "validated": True,
                    "overview": _aes_encrypt(vault_key, json.dumps(overview).encode(), vault_kid),
                    "details": _aes_encrypt(vault_key, json.dumps(details).encode(), vault_kid),
                }
            ),
        ),
    )

    manifest.items[item_uuid] = {
        "title": title,
        "vault_uuid": vault_uuid,
        "account_uuid": account.account_uuid,
        "state": state,
        "password": password,
        "username": f"user{position}",
        "is_favorite": position == 2,
    }


def build_default(out_path: Path) -> FixtureManifest:
    return build(FixtureSpec(), out_path)
