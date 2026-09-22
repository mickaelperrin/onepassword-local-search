"""Turn a master password into a usable set of keys, one account at a time.

Replaces the old `CryptoService._get_base_keys`, which read the Master Unlock Key
out of a session file `op` no longer writes, keyed by an `OP_SESSION_*` variable
`op` no longer exports.

One account at a time is not an implementation detail. The two accounts on the
machine this was built against have **different** master passwords, so a single
global prompt would have failed one of them and left no way to say which. Every
method here reports per account, and the caller re-prompts for the ones still
locked.

Nothing validates the derived key explicitly. A wrong master password fails the
AES-GCM authentication tag on the account's `encSymKey`, which is a 128-bit proof
and free. That failure is translated into `bad_password` so callers never see a
raw `InvalidTag`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Literal

from cryptography.exceptions import InvalidTag

from onepassword_local_search.crypto.kdf import (
    KdfError,
    MalformedSecretKeyError,
    Pbes2Params,
    SecretKey,
    UnsupportedKdfError,
    derive_muk,
)
from onepassword_local_search.crypto.keyring import (
    MASTER_KID,
    Keyring,
    build_keyring,
    load_vault_keys,
)
from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.services.ConfigFileService import ConfigFileService
from onepassword_local_search.services.StorageService import StorageService

UnlockStatus = Literal[
    "unlocked",
    "bad_password",
    "no_secret_key",
    "no_root_keyset",
    "unsupported_kdf",
    #: A kept Master Unlock Key that no longer opens the account -- its master
    #: password has been changed in 1Password since the key was sealed.
    "stale_key",
    "error",
]


@dataclass
class AccountUnlockResult:
    account_uuid: str
    email: str
    status: UnlockStatus
    keyring: Keyring | None = None
    detail: str | None = None
    vaults_opened: int = 0
    vaults_skipped: list[str] = field(default_factory=list)
    #: The item this account's master password was read from, when it was chained.
    chained_from: str | None = None
    #: Reopened from a key sealed to the Secure Enclave, on a Touch ID.
    from_seal: bool = False

    @property
    def ok(self) -> bool:
        return self.status == "unlocked"

    def __repr__(self) -> str:
        # Must never render the keyring.
        return (
            f"<AccountUnlockResult {self.account_uuid} {self.status} "
            f"vaults={self.vaults_opened}+{len(self.vaults_skipped)} skipped>"
        )


class UnlockService:
    def __init__(self, storage: StorageService, config: ConfigFileService) -> None:
        self.storage = storage
        self.config = config

    def candidate_accounts(self) -> list[dict]:
        """Accounts that carry a root keyset, so are unlockable at all."""
        candidates = []
        for account in self.storage.get_accounts():
            keysets = self.storage.get_keysets(account["account_uuid"])
            if any(ks.get("encryptedBy") == MASTER_KID for ks in keysets):
                candidates.append(account)
        return candidates

    def unlock_account(
        self,
        account_uuid: str,
        master_password: str,
        on_muk: Callable[[str, bytes], None] | None = None,
    ) -> AccountUnlockResult:
        """Derive the Master Unlock Key and open the account with it.

        `on_muk` receives a copy of the key once it has proven right, which is what lets
        the daemon seal it to the Secure Enclave and survive a restart on Touch ID alone.
        It is never called for a wrong password.
        """
        account = self.storage.get_account(account_uuid)
        if account is None:
            return AccountUnlockResult(
                account_uuid, "", "error", detail="no such account in the local database"
            )
        email = account.get("user_email", "")

        keysets = self.storage.get_keysets(account_uuid)
        root = next((ks for ks in keysets if ks.get("encryptedBy") == MASTER_KID), None)
        if root is None:
            return AccountUnlockResult(
                account_uuid, email, "no_root_keyset", detail="the account has no root keyset"
            )

        try:
            secret_key = SecretKey.parse(
                self.config.get_secret_key_from_account_uuid(account_uuid)
            )
        except ManagedException as exc:
            return AccountUnlockResult(account_uuid, email, "no_secret_key", detail=str(exc))
        except MalformedSecretKeyError as exc:
            return AccountUnlockResult(account_uuid, email, "no_secret_key", detail=str(exc))

        try:
            params = Pbes2Params.from_jwe_header(root["encSymKey"])
        except UnsupportedKdfError as exc:
            return AccountUnlockResult(account_uuid, email, "unsupported_kdf", detail=str(exc))

        muk = derive_muk(master_password, secret_key, email, params)
        # Copied before the keyring takes it: the keyring wipes its keys on lock.
        kept = bytes(muk) if on_muk is not None else None
        result = self._open(account_uuid, email, keysets, muk, "bad_password", "incorrect master password")
        if result.ok and kept is not None:
            on_muk(account_uuid, kept)
        return result

    def unlock_account_with_muk(self, account_uuid: str, muk: bytes) -> AccountUnlockResult:
        """Open an account from a Master Unlock Key kept earlier -- no password, no KDF."""
        account = self.storage.get_account(account_uuid)
        if account is None:
            return AccountUnlockResult(
                account_uuid, "", "error", detail="no such account in the local database"
            )
        keysets = self.storage.get_keysets(account_uuid)
        if not any(ks.get("encryptedBy") == MASTER_KID for ks in keysets):
            return AccountUnlockResult(
                account_uuid, account.get("user_email", ""), "no_root_keyset",
                detail="the account has no root keyset",
            )
        return self._open(
            account_uuid,
            account.get("user_email", ""),
            keysets,
            bytearray(muk),
            "stale_key",
            "the kept key no longer opens this account; its master password has likely changed",
        )

    def _open(self, account_uuid, email, keysets, muk, wrong_status, wrong_detail) -> AccountUnlockResult:
        try:
            keyring = build_keyring(muk, keysets)
        except InvalidTag:
            # The only expected cause: the key is wrong -- a mistyped password, or a
            # kept key its account has outgrown.
            return AccountUnlockResult(account_uuid, email, wrong_status, detail=wrong_detail)
        except (KdfError, ValueError) as exc:
            return AccountUnlockResult(account_uuid, email, "error", detail=str(exc))

        opened, skipped = load_vault_keys(
            keyring, self.storage.get_vaults(account_uuid)
        )
        return AccountUnlockResult(
            account_uuid,
            email,
            "unlocked",
            keyring=keyring,
            vaults_opened=opened,
            vaults_skipped=skipped,
        )

    def unlock_all(
        self, master_password: str, account_uuids: list[str] | None = None
    ) -> list[AccountUnlockResult]:
        """Try one password against several accounts.

        Returns a result per account rather than a single verdict, because the
        accounts genuinely do not share a password and the caller needs to know
        which ones are still shut.
        """
        if account_uuids is None:
            account_uuids = [a["account_uuid"] for a in self.candidate_accounts()]
        return [self.unlock_account(uuid_, master_password) for uuid_ in account_uuids]
