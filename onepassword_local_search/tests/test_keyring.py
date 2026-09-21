"""Tests for the keyring and the full unwrap chain.

These exercise the whole path from a master password down to an item's password,
against a database built by the factory. What they cannot prove is that the
derivation matches 1Password's -- the fixture is encrypted with this same code.
`test_kdf.py` covers that with RFC vectors, and `spikes/spike_2skd.py` proved it
against the real database.

What they do prove is the part that actually broke version 1.x: resolution order,
rotated keysets, and vaults this account cannot read.
"""

from __future__ import annotations

import json
import sqlite3

import pytest

from onepassword_local_search.crypto.kdf import Pbes2Params, SecretKey, derive_muk
from onepassword_local_search.crypto.keyring import (
    MASTER_KID,
    UnknownKeyError,
    UnsupportedEncryptionError,
    build_keyring,
    load_vault_keys,
)

KEYSET_OBJECT_TYPE = 36


def _rows(manifest, table: str, account_uuid: str) -> list[dict]:
    con = sqlite3.connect(f"{manifest.path.as_uri()}?mode=ro", uri=True)
    try:
        if table == "keysets":
            cursor = con.execute(
                "SELECT key_name, data FROM objects_associated WHERE type = ? AND account_uuid = ?",
                (KEYSET_OBJECT_TYPE, account_uuid),
            )
            return [{"key_name": name, **json.loads(blob)} for name, blob in cursor]
        cursor = con.execute(
            f"SELECT vault_uuid, data FROM {table} WHERE account_uuid = ?", (account_uuid,)
        )
        return [{"vault_uuid": vault_uuid, **json.loads(blob)} for vault_uuid, blob in cursor]
    finally:
        con.close()


def _unlock(manifest, account):
    """Derive the MUK and open every key reachable from it."""
    keysets = _rows(manifest, "keysets", account.account_uuid)
    root = next(ks for ks in keysets if ks["encryptedBy"] == MASTER_KID)
    params = Pbes2Params.from_jwe_header(root["encSymKey"])
    muk = derive_muk(
        account.master_password, SecretKey.parse(account.secret_key), account.email, params
    )
    ring = build_keyring(muk, keysets)
    opened, skipped = load_vault_keys(ring, _rows(manifest, "vaults", account.account_uuid))
    return ring, opened, skipped


@pytest.fixture(scope="session")
def unlocked(fixture_db):
    """Both accounts unlocked, keyed by account uuid."""
    return {
        account.account_uuid: _unlock(fixture_db, account) for account in fixture_db.accounts
    }


class TestKeysetResolution:
    def test_every_keyset_resolves(self, fixture_db, unlocked):
        """Rotated keysets are stored out of order, so a sequential walk would fail."""
        for account in fixture_db.accounts:
            ring, _, _ = unlocked[account.account_uuid]
            assert ring.unresolved == set()

    def test_the_master_key_opens_the_chain(self, fixture_db, unlocked):
        for account in fixture_db.accounts:
            ring, _, _ = unlocked[account.account_uuid]
            assert ring.has(MASTER_KID)
            assert len(ring) > 1

    def test_a_wrong_master_password_fails_the_tag(self, fixture_db):
        """The oracle the whole unlock flow relies on to tell a bad password apart."""
        from cryptography.exceptions import InvalidTag

        account = fixture_db.accounts[0]
        keysets = _rows(fixture_db, "keysets", account.account_uuid)
        root = next(ks for ks in keysets if ks["encryptedBy"] == MASTER_KID)
        params = Pbes2Params.from_jwe_header(root["encSymKey"])
        muk = derive_muk("not the password", SecretKey.parse(account.secret_key), account.email, params)
        with pytest.raises(InvalidTag):
            build_keyring(muk, keysets)

    def test_accounts_do_not_share_keys(self, fixture_db, unlocked):
        """Each account has its own root keyset; one must not open another's vaults."""
        first, second = fixture_db.accounts
        ring, _, _ = unlocked[first.account_uuid]
        other_vaults = _rows(fixture_db, "vaults", second.account_uuid)
        opened, skipped = load_vault_keys(ring, other_vaults)
        assert opened == 0
        assert len(skipped) == len(other_vaults)


class TestVaultKeys:
    def test_readable_vaults_open(self, fixture_db, unlocked):
        for account in fixture_db.accounts:
            _, opened, _ = unlocked[account.account_uuid]
            expected = sum(
                1
                for v in fixture_db.vaults.values()
                if v["account_uuid"] == account.account_uuid and v["readable"]
            )
            assert opened == expected

    def test_unreadable_vaults_are_skipped_not_fatal(self, fixture_db, unlocked):
        """Version 1.x raised here, which is why `list` died on such accounts."""
        for account in fixture_db.accounts:
            _, _, skipped = unlocked[account.account_uuid]
            expected = [
                uuid_
                for uuid_, v in fixture_db.vaults.items()
                if v["account_uuid"] == account.account_uuid and not v["readable"]
            ]
            assert sorted(skipped) == sorted(expected)

    def test_vault_names_decrypt(self, fixture_db, unlocked):
        for account in fixture_db.accounts:
            ring, _, _ = unlocked[account.account_uuid]
            for vault in _rows(fixture_db, "vaults", account.account_uuid):
                expected = fixture_db.vaults[vault["vault_uuid"]]
                if not expected["readable"]:
                    continue
                attrs = ring.decrypt_json(vault["enc_attrs"])
                assert attrs["name"] == expected["name"]


class TestItemDecryption:
    def _items(self, manifest, account_uuid):
        con = sqlite3.connect(f"{manifest.path.as_uri()}?mode=ro", uri=True)
        try:
            cursor = con.execute(
                "SELECT item_uuid, data FROM items WHERE account_uuid = ?", (account_uuid,)
            )
            return [(item_uuid, json.loads(blob)) for item_uuid, blob in cursor]
        finally:
            con.close()

    def test_overviews_and_details_decrypt(self, fixture_db, unlocked):
        checked = 0
        for account in fixture_db.accounts:
            ring, _, _ = unlocked[account.account_uuid]
            for item_uuid, item in self._items(fixture_db, account.account_uuid):
                expected = fixture_db.items[item_uuid]
                if not fixture_db.vaults[expected["vault_uuid"]]["readable"]:
                    continue
                overview = ring.decrypt_json(item["overview"])
                assert overview.get("title") == expected["title"]
                details = ring.decrypt_json(item["details"])
                password = next(
                    f["value"] for f in details["fields"] if f["designation"] == "password"
                )
                assert password == expected["password"]
                checked += 1
        assert checked > 0

    def test_an_item_without_a_title_does_not_break(self, fixture_db, unlocked):
        """Regression for commit 5e33023: some overviews carry no title at all."""
        untitled = [i for i in fixture_db.readable_items().values() if i["title"] is None]
        assert untitled, "the fixture must contain at least one untitled item"
        for account in fixture_db.accounts:
            ring, _, _ = unlocked[account.account_uuid]
            for item_uuid, item in self._items(fixture_db, account.account_uuid):
                if fixture_db.items[item_uuid]["title"] is not None:
                    continue
                if not fixture_db.vaults[fixture_db.items[item_uuid]["vault_uuid"]]["readable"]:
                    continue
                assert "title" not in ring.decrypt_json(item["overview"])

    def test_items_in_unreadable_vaults_stay_shut(self, fixture_db, unlocked):
        for account in fixture_db.accounts:
            ring, _, _ = unlocked[account.account_uuid]
            for item_uuid, item in self._items(fixture_db, account.account_uuid):
                vault_uuid = fixture_db.items[item_uuid]["vault_uuid"]
                if fixture_db.vaults[vault_uuid]["readable"]:
                    continue
                with pytest.raises(UnknownKeyError):
                    ring.decrypt_json(item["overview"])


class TestKeyringErrors:
    def test_an_unknown_kid_is_named(self, fixture_db, unlocked):
        ring, _, _ = unlocked[fixture_db.accounts[0].account_uuid]
        with pytest.raises(UnknownKeyError) as caught:
            ring.decrypt({"kid": "nobody", "enc": "A256GCM", "iv": "AAAA", "data": "AAAA"})
        assert caught.value.kid == "nobody"

    def test_an_unknown_algorithm_is_named(self, fixture_db, unlocked):
        ring, _, _ = unlocked[fixture_db.accounts[0].account_uuid]
        with pytest.raises(UnsupportedEncryptionError, match="ChaCha20"):
            ring.decrypt({"kid": MASTER_KID, "enc": "ChaCha20", "data": "AAAA"})

    def test_wipe_empties_the_ring(self, fixture_db):
        ring, _, _ = _unlock(fixture_db, fixture_db.accounts[0])
        assert len(ring) > 1
        ring.wipe()
        assert len(ring) == 0
        assert not ring.has(MASTER_KID)
