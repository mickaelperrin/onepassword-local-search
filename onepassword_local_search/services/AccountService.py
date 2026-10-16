"""Routes an item to the account that can decrypt it.

Rewritten around `account_uuid`. The previous version keyed accounts on an integer
`id` column that the 1Password 8.12 schema removed, and it hard-coded
`account['id'] == 1` to pick a "main" account whose session the others borrowed
their keys through. Both ideas are gone: the id no longer exists, and each account
carries its own root keyset, so there is no main account to be secondary to.

`SecondaryCryptoService` disappears with that distinction -- it was a near-copy of
its parent whose only real difference was a typo.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.lib.private_files import ensure_private_dir, write_private
from onepassword_local_search.models.Item import Item
from onepassword_local_search.services.ConfigFileService import ConfigFileService
from onepassword_local_search.services.DecryptService import DecryptService
from onepassword_local_search.services.StorageService import StorageService
from onepassword_local_search.services.UnlockService import AccountUnlockResult, UnlockService

@dataclass(frozen=True)
class ChainedUnlock:
    """An account whose master password is kept in an item of another account.

    The case it exists for: a business account's master password stored in the
    personal vault, so that typing the personal one unlocks both. Anyone holding the
    personal master password already holds the business one, so reading it from there
    opens nothing that was not already open.
    """

    item_uuid: str
    field: str = "password"


def read_unlock_chain_entries(path: Path) -> dict[str, dict]:
    """The file as stored: uuids and field names, never a secret."""
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def write_unlock_chain_entries(path: Path, entries: dict[str, dict]) -> None:
    ensure_private_dir(path.parent)
    write_private(path, json.dumps(entries, indent=2, sort_keys=True))


def load_unlock_chains(path: Path) -> dict[str, ChainedUnlock]:
    """Target account uuid -> where its master password is kept. Missing file, none."""
    raw = read_unlock_chain_entries(path)
    return {
        account_uuid: ChainedUnlock(entry["item_uuid"], entry.get("field", "password"))
        for account_uuid, entry in raw.items()
        if isinstance(entry, dict) and entry.get("item_uuid")
    }


#: Asked for a master password, given an account's e-mail address.
PasswordProvider = Callable[[str], str]


class AccountService:
    """Holds the unlocked accounts and knows which one owns which vault."""

    def __init__(
        self,
        storage: StorageService,
        config: ConfigFileService,
        password_provider: PasswordProvider | None = None,
    ) -> None:
        self.storage = storage
        self.config = config
        self.unlockService = UnlockService(storage, config)
        self.password_provider = password_provider
        self.decryptors: dict[str, DecryptService] = {}
        self._vault_owner: dict[str, str] = {}

    # -- unlocking -----------------------------------------------------------

    def adopt(self, result: AccountUnlockResult) -> None:
        """Take ownership of an already-unlocked account."""
        if not result.ok or result.keyring is None:
            raise ManagedException(
                f"account {result.account_uuid} is not unlocked: {result.detail}"
            )
        self.decryptors[result.account_uuid] = DecryptService(
            result.keyring, result.account_uuid
        )
        for vault in self.storage.get_vaults(result.account_uuid):
            self._vault_owner[vault["vault_uuid"]] = result.account_uuid

    def unlock_interactively(
        self,
        account_uuids: Iterable[str] | None = None,
        chains: dict[str, ChainedUnlock] | None = None,
        ask: bool = True,
        on_muk: Callable[[str, bytes], None] | None = None,
    ) -> list[AccountUnlockResult]:
        """Ask for a password per account, since they need not share one.

        Accounts are asked for individually rather than once globally: on the
        machine this was built for, the two accounts have different master
        passwords, so one prompt would silently fail half the work.

        An account in `chains` is not asked for when its master password can be read
        from an account already open. It comes last for that reason, whatever order it
        was listed in. Should the stored password not open it -- changed in 1Password,
        item not updated -- it is asked for like any other, never left locked in
        silence.

        An account already open -- reopened from the Secure Enclave -- is left alone.
        With `ask` false nothing is ever prompted for: what no chain can open stays
        locked. `on_muk` receives the key of every account whose password was typed,
        and only those: what was typed is what gets sealed.
        """
        chains = chains or {}
        if self.password_provider is None:
            raise ManagedException("no password provider configured")

        targets = (
            list(account_uuids)
            if account_uuids is not None
            else [a["account_uuid"] for a in self.unlockService.candidate_accounts()]
        )

        # Stable: chained accounts move to the end, everything else keeps its order.
        targets = sorted(targets, key=lambda uuid: uuid in chains)

        results = []
        for account_uuid in targets:
            if account_uuid in self.decryptors:
                continue
            result = self._unlock_through(account_uuid, chains[account_uuid]) if account_uuid in chains else None
            if result is None:
                if not ask:
                    continue
                account = self.storage.get_account(account_uuid) or {}
                password = self.password_provider(account.get("user_email", account_uuid))
                result = self.unlockService.unlock_account(account_uuid, password, on_muk=on_muk)
                del password
            if result.ok:
                self.adopt(result)
            results.append(result)
        return results

    def _unlock_through(self, account_uuid: str, chain: ChainedUnlock) -> AccountUnlockResult | None:
        """Unlock with the master password kept in `chain`, or None to ask for it."""
        password = self._read_kept_password(chain)
        if password is None:
            return None
        result = self.unlockService.unlock_account(account_uuid, password)
        del password
        if not result.ok:
            return None
        result.chained_from = chain.item_uuid
        return result

    def _read_kept_password(self, chain: ChainedUnlock) -> str | None:
        """The stored master password, if an account already open can decrypt it."""
        row = self.storage.get_item(chain.item_uuid)
        if row is None:
            return None
        item = Item(row)
        if not self.can_decrypt(item):
            return None
        try:
            decrypted = self.get_decryptor(item.vaultId).decrypt_item(item, part="full")
            return decrypted.get(chain.field, strict=True, output=False) or None
        except ManagedException:
            return None

    # -- routing -------------------------------------------------------------

    @property
    def unlocked_accounts(self) -> list[str]:
        return list(self.decryptors)

    @property
    def available_vaults(self) -> list[str]:
        return [
            vault_uuid
            for vault_uuid, owner in self._vault_owner.items()
            if self.decryptors[owner].keyring.has(f"vault:{vault_uuid}")
        ]

    def can_decrypt(self, item: Item) -> bool:
        decryptor = self.decryptors.get(self._vault_owner.get(item.vaultId, ""))
        return decryptor is not None and decryptor.can_decrypt(item)

    def get_decryptor(self, vault_uuid: str) -> DecryptService:
        owner = self._vault_owner.get(vault_uuid)
        if owner is None or owner not in self.decryptors:
            raise ManagedException(
                f"no unlocked account owns vault {vault_uuid}. Unlock the account it "
                f"belongs to, or check that it is shared with you."
            )
        return self.decryptors[owner]

    def lock(self) -> None:
        for decryptor in self.decryptors.values():
            decryptor.keyring.wipe()
        self.decryptors.clear()
        self._vault_owner.clear()
