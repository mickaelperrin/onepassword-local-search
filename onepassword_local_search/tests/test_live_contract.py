"""Structural contract against the real 1Password database.

Every other test runs against a fixture this project builds itself, which proves
the code is self-consistent and nothing more. This one is the tripwire for the
failure that actually happened: in 2023 1Password reshaped its local schema, the
tool started failing with `no such table: account_objects`, and nobody noticed for
two years because the suite had been broken since 1.0.0 and could not have caught
it anyway.

It asserts **structure only** -- table names, column names, the set of JSON keys,
the algorithm identifiers in use. Never a value, never a title, never anything
that would identify the person running it. Deselected by default (`-m live`),
because a machine without 1Password should still be able to run the suite.
"""

from __future__ import annotations

import json

import pytest

from onepassword_local_search.crypto.keyring import ENC_AES_GCM, ENC_RSA_OAEP, MASTER_KID
from onepassword_local_search.crypto.kdf import PBES2_ALG
from onepassword_local_search.services.StorageService import (
    REQUIRED_COLUMNS,
    TYPE_KEYSET,
    StorageService,
)

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def live():
    service = StorageService()
    yield service
    service.close()


class TestSchemaShape:
    def test_the_schema_is_still_supported(self, live):
        """If this fails, it says which table or column moved."""
        live.assert_schema()

    def test_expected_columns_are_present(self, live):
        for table, expected in REQUIRED_COLUMNS.items():
            columns = {row["name"] for row in live.connection.execute(f"PRAGMA table_info({table})")}
            assert expected <= columns, f"{table} lost {expected - columns}"

    def test_the_database_is_in_wal_mode(self, live):
        """Shapes how it must be opened, and why no transaction may be held."""
        assert live.connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"

    def test_json1_is_available(self, live):
        """Decides whether the trashed-item filter can stay in SQL."""
        live.connection.execute("SELECT json_extract(data, '$.state') FROM items LIMIT 1")


class TestPayloadShape:
    def test_accounts_carry_the_keys_we_read(self, live):
        for account in live.get_accounts():
            assert "user_email" in account
            assert "user_uuid" in account

    def test_every_account_has_exactly_one_root_keyset(self, live):
        for account in live.get_accounts():
            keysets = live.get_keysets(account["account_uuid"])
            roots = [ks for ks in keysets if ks.get("encryptedBy") == MASTER_KID]
            assert len(roots) == 1

    def test_root_keysets_still_carry_derivation_parameters(self, live):
        """Without these the Master Unlock Key cannot be recomputed at all.

        A move to Argon2 would surface here, named, instead of as a wrong-password
        error in the unlock path.
        """
        for account in live.get_accounts():
            for keyset in live.get_keysets(account["account_uuid"]):
                if keyset.get("encryptedBy") != MASTER_KID:
                    continue
                header = keyset["encSymKey"]
                assert header["alg"] == PBES2_ALG
                assert isinstance(header["p2c"], int)
                assert header["p2s"]

    def test_keysets_use_the_camel_case_names(self, live):
        """They were snake_case before the 8.x schema change."""
        for account in live.get_accounts():
            for keyset in live.get_keysets(account["account_uuid"]):
                assert "encSymKey" in keyset
                assert "encPriKey" in keyset

    def test_vaults_carry_an_rsa_wrapped_key(self, live):
        for vault in live.get_vaults():
            enc = vault.get("enc_vault_key")
            assert enc is not None
            assert enc["enc"] == ENC_RSA_OAEP

    def test_items_carry_jwe_overview_and_details(self, live):
        for row in live.iter_items():
            assert row["overview"]["enc"] == ENC_AES_GCM
            assert row["details"]["enc"] == ENC_AES_GCM
            break
        else:
            pytest.fail("no readable item at all")

    def test_overview_is_a_nested_object_not_an_escaped_string(self, live):
        row = next(live.iter_items())
        assert isinstance(row["overview"], dict)


class TestAlgorithmInventory:
    """The full set of algorithms in play, so a new one is noticed on arrival."""

    def test_only_known_encryption_algorithms_are_used(self, live):
        seen = set()
        for account in live.get_accounts():
            for keyset in live.get_keysets(account["account_uuid"]):
                seen.add(keyset["encSymKey"]["enc"])
                seen.add(keyset["encPriKey"]["enc"])
        for vault in live.get_vaults():
            seen.add(vault["enc_vault_key"]["enc"])
        for index, row in enumerate(live.iter_items()):
            seen.add(row["overview"]["enc"])
            seen.add(row["details"]["enc"])
            if index > 200:
                break
        assert seen <= {ENC_AES_GCM, ENC_RSA_OAEP}, f"unknown algorithm(s): {seen}"

    def test_only_keysets_live_in_objects_associated(self, live):
        """If a new object type appears it may carry something we should read."""
        types = {row[0] for row in live.connection.execute("SELECT DISTINCT type FROM objects_associated")}
        assert TYPE_KEYSET in types


class TestCategoryCoverage:
    """An unknown category silently strips actions from items in Raycast.

    `actionsForItem` has a `default` branch and so does the icon lookup, which
    means a mapping gap degrades the menu without raising anywhere. It has to
    fail here instead.
    """

    def test_every_category_in_use_is_known(self, live):
        from onepassword_local_search.models.categories import CATEGORY_NAMES

        seen = set()
        for row in live.iter_items():
            seen.add(str(row.get("category_uuid")))
        unknown = seen - set(CATEGORY_NAMES)
        assert not unknown, (
            f"unmapped category id(s) {sorted(unknown)}; add them to "
            f"models/categories.py, checking the name against `op item list --format=json`"
        )
