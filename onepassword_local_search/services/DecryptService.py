"""Decrypt items with an already-unlocked keyring.

Successor to `CryptoService`, minus everything that was about acquiring keys --
that now lives in `UnlockService` -- and minus the main/secondary account split,
which existed because the old chain reached the second account's keys through the
first one's session. Each account carries its own root keyset, so the distinction
had no basis even then.

The split between `overview` and `details` is a security boundary, not a
convenience. Overviews hold titles, URLs and tags; details hold the secrets. The
daemon decrypts every overview at unlock so listing and searching cost nothing,
and touches details only when a caller asks for one specific item. Decrypting
everything eagerly would put 7822 passwords in the process's memory for no gain.
"""

from __future__ import annotations

import json
from typing import Literal

from onepassword_local_search.crypto.keyring import Keyring, UnknownKeyError
from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.models.Item import Item

Part = Literal["overview", "details", "full"]


class DecryptService:
    """Holds one account's keyring and opens that account's items."""

    def __init__(self, keyring: Keyring, account_uuid: str | None = None) -> None:
        self.keyring = keyring
        self.account_uuid = account_uuid

    def can_decrypt(self, item: Item) -> bool:
        """Whether the vault this item lives in was opened at unlock."""
        return self.keyring.has(f"vault:{item.vaultId}")

    def decrypt_item(self, item: Item, part: Part = "full") -> Item:
        if part in ("overview", "full"):
            item.overview = self._decrypt(item, item.encryptedOverview, "overview")
        if part in ("details", "full"):
            item.details = self._decrypt(item, item.encryptedDetails, "details")
        return item

    def _decrypt(self, item: Item, payload: dict | None, what: str) -> dict:
        if not payload:
            return {}
        try:
            plaintext = self.keyring.decrypt(payload)
        except UnknownKeyError as exc:
            raise ManagedException(
                f"cannot decrypt the {what} of item {item.uuid}: its vault "
                f"({item.vaultId}) was not unlocked. It is most likely shared with a "
                f"group this account does not belong to."
            ) from exc
        return json.loads(plaintext)
