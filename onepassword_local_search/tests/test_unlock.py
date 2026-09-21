"""Tests for unlocking and decrypting, end to end from a master password.

The behaviour these pin down is the one the real machine forced: two accounts
with two different master passwords. A single global unlock would have failed one
of them with no way to say which.
"""

from __future__ import annotations

import pytest

from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.models.Item import Item
from onepassword_local_search.services.DecryptService import DecryptService
from onepassword_local_search.services.StorageService import StorageService
from onepassword_local_search.services.UnlockService import UnlockService


class FakeConfig:
    """Stands in for the op CLI config, which the fixture has no business owning."""

    def __init__(self, accounts):
        self._keys = {a.account_uuid: a.secret_key for a in accounts}

    def get_secret_key_from_account_uuid(self, account_uuid):
        try:
            return self._keys[account_uuid]
        except KeyError:
            raise ManagedException(f"Unable to find account {account_uuid}")


@pytest.fixture
def unlock_service(fixture_db):
    storage = StorageService(str(fixture_db.path))
    yield UnlockService(storage, FakeConfig(fixture_db.accounts))
    storage.close()


class TestUnlock:
    def test_the_right_password_unlocks_its_account(self, fixture_db, unlock_service):
        for account in fixture_db.accounts:
            result = unlock_service.unlock_account(
                account.account_uuid, account.master_password
            )
            assert result.ok, result.detail
            assert result.vaults_opened > 0

    def test_a_wrong_password_is_named_not_raised(self, fixture_db, unlock_service):
        """Callers must never see a raw InvalidTag from three layers down."""
        account = fixture_db.accounts[0]
        result = unlock_service.unlock_account(account.account_uuid, "wrong")
        assert result.status == "bad_password"
        assert result.keyring is None

    def test_one_password_does_not_open_the_other_account(self, fixture_db, unlock_service):
        """The two real accounts have different master passwords."""
        first, second = fixture_db.accounts
        results = unlock_service.unlock_all(first.master_password)
        by_uuid = {r.account_uuid: r for r in results}
        assert by_uuid[first.account_uuid].ok
        assert by_uuid[second.account_uuid].status == "bad_password"

    def test_unlock_all_reports_per_account(self, fixture_db, unlock_service):
        results = unlock_service.unlock_all(fixture_db.accounts[1].master_password)
        assert len(results) == len(fixture_db.accounts)
        assert sum(1 for r in results if r.ok) == 1

    def test_candidate_accounts_are_those_with_a_root_keyset(self, fixture_db, unlock_service):
        candidates = {a["account_uuid"] for a in unlock_service.candidate_accounts()}
        assert candidates == {a.account_uuid for a in fixture_db.accounts}

    def test_an_unknown_account_is_reported(self, unlock_service):
        result = unlock_service.unlock_account("NOSUCHACCOUNT", "whatever")
        assert result.status == "error"

    def test_a_missing_secret_key_is_reported(self, fixture_db):
        """Half the derivation lives in the op config; without it, say so."""
        storage = StorageService(str(fixture_db.path))
        try:
            service = UnlockService(storage, FakeConfig([]))
            account = fixture_db.accounts[0]
            result = service.unlock_account(account.account_uuid, account.master_password)
            assert result.status == "no_secret_key"
        finally:
            storage.close()

    def test_unreadable_vaults_are_reported_not_fatal(self, fixture_db, unlock_service):
        account = fixture_db.accounts[0]
        result = unlock_service.unlock_account(account.account_uuid, account.master_password)
        expected = [
            uuid_
            for uuid_, vault in fixture_db.vaults.items()
            if vault["account_uuid"] == account.account_uuid and not vault["readable"]
        ]
        assert sorted(result.vaults_skipped) == sorted(expected)

    def test_repr_never_renders_the_keyring(self, fixture_db, unlock_service):
        account = fixture_db.accounts[0]
        result = unlock_service.unlock_account(account.account_uuid, account.master_password)
        assert "keyring" not in repr(result).lower() or "Keyring" not in repr(result)
        assert account.master_password not in repr(result)


class TestDecrypt:
    @pytest.fixture
    def opened(self, fixture_db, unlock_service):
        account = fixture_db.accounts[0]
        result = unlock_service.unlock_account(account.account_uuid, account.master_password)
        return account, result, DecryptService(result.keyring, account.account_uuid)

    def test_an_item_yields_its_title_and_password(self, fixture_db, unlock_service, opened):
        account, _, decryptor = opened
        storage = unlock_service.storage
        checked = 0
        for row in storage.iter_items(account_uuids=[account.account_uuid]):
            expected = fixture_db.items[row["item_uuid"]]
            if not fixture_db.vaults[expected["vault_uuid"]]["readable"]:
                continue
            item = decryptor.decrypt_item(Item(row))
            assert item.get("title", strict=False) == (expected["title"] or "")
            assert item.get("password") == expected["password"]
            checked += 1
        assert checked > 0

    def test_a_field_in_a_named_section_resolves(self, fixture_db, unlock_service, opened):
        account, _, decryptor = opened
        row = next(
            r
            for r in unlock_service.storage.iter_items(account_uuids=[account.account_uuid])
            if fixture_db.vaults[fixture_db.items[r["item_uuid"]]["vault_uuid"]]["readable"]
        )
        item = decryptor.decrypt_item(Item(row))
        assert item.get("Extra;;note").startswith("note ")

    def test_overview_only_leaves_details_shut(self, fixture_db, unlock_service, opened):
        """The boundary that keeps 7822 passwords out of the daemon's memory."""
        account, _, decryptor = opened
        row = next(
            r
            for r in unlock_service.storage.iter_items(account_uuids=[account.account_uuid])
            if fixture_db.vaults[fixture_db.items[r["item_uuid"]]["vault_uuid"]]["readable"]
        )
        item = decryptor.decrypt_item(Item(row), part="overview")
        assert item.overview
        assert item.details == {}

    def test_an_unreadable_vault_is_explained_not_crashed(
        self, fixture_db, unlock_service, opened
    ):
        account, _, decryptor = opened
        row = next(
            r
            for r in unlock_service.storage.iter_items(
                account_uuids=[account.account_uuid], include_archived=True
            )
            if not fixture_db.vaults[fixture_db.items[r["item_uuid"]]["vault_uuid"]]["readable"]
        )
        item = Item(row)
        assert not decryptor.can_decrypt(item)
        with pytest.raises(ManagedException, match="not unlocked"):
            decryptor.decrypt_item(item)

    def test_a_missing_field_is_strict_by_default(self, fixture_db, unlock_service, opened):
        account, _, decryptor = opened
        row = next(
            r
            for r in unlock_service.storage.iter_items(account_uuids=[account.account_uuid])
            if fixture_db.vaults[fixture_db.items[r["item_uuid"]]["vault_uuid"]]["readable"]
        )
        item = decryptor.decrypt_item(Item(row))
        with pytest.raises(ManagedException, match="Unable to find field"):
            item.get("nosuchfield")
        assert item.get("nosuchfield", strict=False) == ""

    def test_item_repr_never_shows_a_password(self, fixture_db, unlock_service, opened):
        account, _, decryptor = opened
        row = next(
            r
            for r in unlock_service.storage.iter_items(account_uuids=[account.account_uuid])
            if fixture_db.vaults[fixture_db.items[r["item_uuid"]]["vault_uuid"]]["readable"]
        )
        item = decryptor.decrypt_item(Item(row))
        expected = fixture_db.items[row["item_uuid"]]["password"]
        assert expected not in repr(item)
        assert "decrypted" in repr(item)

    def test_totp_is_named_when_absent(self, fixture_db, unlock_service, opened):
        """The fixture has no one-time password field, so this must explain rather
        than raise a TypeError from iterating a missing sections list."""
        account, _, decryptor = opened
        row = next(
            r
            for r in unlock_service.storage.iter_items(account_uuids=[account.account_uuid])
            if fixture_db.vaults[fixture_db.items[r["item_uuid"]]["vault_uuid"]]["readable"]
        )
        item = decryptor.decrypt_item(Item(row))
        with pytest.raises(ManagedException, match="One-time password"):
            item.get_totp()
