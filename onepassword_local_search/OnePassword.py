"""The façade: get an item, list items, maintain the uuid mapping.

Signatures are preserved deliberately. `onepassword-tools` imports this class and
calls `get(uuid, output=False)`, `get_items(search, op)` and `is_authenticated()`,
so they are a contract even though everything underneath them has been rewritten.

What changed under the hood: keys are derived from a master password rather than
scavenged from an `op` session file, accounts are addressed by `account_uuid`
rather than by an integer id the schema no longer has, and the uuid mapping lives
in our own database instead of inside 1Password's.
"""

from __future__ import annotations

import os
import sys
from getpass import getpass

from onepassword_local_search.exceptions.DaemonQuotaExceeded import DaemonQuotaExceeded
from onepassword_local_search.exceptions.DaemonRefused import DaemonRefused
from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.lib.utils import SimpleFormatter
from onepassword_local_search.models.Item import Item
from onepassword_local_search.services.AccountService import AccountService
from onepassword_local_search.services.ConfigFileService import ConfigFileService
from onepassword_local_search.services.MappingStore import MappingStore
from onepassword_local_search.services.StorageService import StorageService


def _prompt_for_password(email: str) -> str:
    try:
        return getpass(f"Master password for {email}: ")
    except EOFError:
        # getpass found neither a terminal nor anything on stdin: say so, instead
        # of the empty line that `str(EOFError())` prints.
        raise ManagedException(
            f"no terminal to ask the master password of {email}; run `op-local unlock` first"
        ) from None


def _has_controlling_tty() -> bool:
    """Whether a master password prompt can reach a human.

    The same test `getpass` makes: it opens /dev/tty and only falls back to stdin
    when there is no controlling terminal. So a redirected stdin inside a
    terminal still gets its prompt; only a process with no terminal at all does not.
    """
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return sys.stdin is not None and sys.stdin.isatty()
    os.close(fd)
    return True


class OnePassword:
    configFileService: ConfigFileService
    mappingStore: MappingStore

    def __init__(
        self,
        custom_uuid_mapping=None,
        disable_session_caching=False,  # kept for signature compatibility; unused
        password_provider=None,
        database_path=None,
    ) -> None:
        # The database is opened on first use, not here. It lives in 1Password's
        # Group Container, which TCC refuses to a terminal app without Full Disk
        # Access (Eyemux, measured 2026-12-19); opening it eagerly made every `get`
        # fail before the daemon -- which holds that access -- was even asked.
        self._database_path = database_path
        self._password_provider = password_provider or _prompt_for_password
        self._storage = None
        self._accounts = None
        self.configFileService = ConfigFileService()
        self.mappingStore = MappingStore()
        self.custom_uuid_mapping = custom_uuid_mapping

    # Both accessors read with `getattr` and both have setters: tests build an
    # instance with `__new__` and assign `accountService` on it directly.

    @property
    def storageService(self) -> StorageService:
        storage = getattr(self, "_storage", None)
        if storage is None:
            storage = StorageService(getattr(self, "_database_path", None))
            storage.assert_schema()
            self._storage = storage
        return storage

    @storageService.setter
    def storageService(self, value: StorageService) -> None:
        self._storage = value

    @property
    def accountService(self) -> AccountService:
        accounts = getattr(self, "_accounts", None)
        if accounts is None:
            accounts = AccountService(
                self.storageService,
                self.configFileService,
                password_provider=getattr(self, "_password_provider", None) or _prompt_for_password,
            )
            self._accounts = accounts
        return accounts

    @accountService.setter
    def accountService(self, value: AccountService) -> None:
        self._accounts = value

    # -- unlocking -----------------------------------------------------------

    def ensure_unlocked(self) -> None:
        """Unlock every account that is not open yet.

        Called lazily so that commands which need no keys -- `version`, `mapping
        list` -- never provoke a password prompt.
        """
        if self.accountService.decryptors:
            return
        from onepassword_local_search.daemon import paths
        from onepassword_local_search.services.AccountService import load_unlock_chains

        # The daemon's chains apply here too: with no daemon answering, `op-local get`
        # and onepassword-tools unlock locally, and would otherwise ask for every
        # master password the daemon had learned to read for itself.
        results = self.accountService.unlock_interactively(chains=load_unlock_chains(paths.unlock_chains_path()))
        if not any(r.ok for r in results):
            details = "; ".join(f"{r.email or r.account_uuid}: {r.detail}" for r in results)
            raise ManagedException(f"no account could be unlocked ({details})")

    def _loaded_decryptors(self) -> dict:
        """The keys this process holds, without building the account service for it.

        A fresh process holds none, so answering "no" must not open the database:
        from a terminal TCC refuses, `is-authenticated` would print the refusal
        instead of a plain no.
        """
        accounts = getattr(self, "_accounts", None)
        return accounts.decryptors if accounts is not None else {}

    def is_authenticated(self, account_uuids=None) -> bool:
        if account_uuids is None:
            if self._daemon_has_keys():
                return True
            return bool(self._loaded_decryptors())
        if isinstance(account_uuids, str):
            account_uuids = [account_uuids]
        decryptors = self._loaded_decryptors()
        return all(uuid_ in decryptors for uuid_ in account_uuids)

    def _daemon_has_keys(self) -> bool:
        """Whether a listening daemon holds unlocked keys. `status` spends no quota.

        The socket is vetted by `available()` first, as in `_try_daemon`: the
        client token is never sent to a socket that failed that check.
        """
        try:
            from onepassword_local_search.daemon.client import DaemonClient
        except ImportError:
            return False
        client = DaemonClient()
        if not client.available():
            return False
        try:
            return bool(client.request("status").get("has_keys"))
        except Exception:
            return False

    def lock(self) -> None:
        # Nothing loaded, nothing to discard: no reason to open the database.
        if getattr(self, "_accounts", None) is not None:
            self._accounts.lock()

    # -- reads ---------------------------------------------------------------

    def _resolve_uuid(self, uuid: str, custom_mapping=None) -> str:
        """Map a custom or LastPass id onto a 1Password one, if it is one."""
        mapped = self.mappingStore.lookup(uuid)
        return mapped or uuid

    def _try_daemon(self, uuid, field):
        """Serve a field from the daemon when one is listening and unlocked.

        This is the whole point of the daemon from the CLI's side: without it,
        every invocation derives keys from scratch and asks for a master
        password. With it, the answer costs a socket round trip.

        No daemon means "fall back to doing it locally", silently: that still
        works, just more slowly and with a prompt. A refusal from the daemon is
        never silent. A quota refusal raises `DaemonQuotaExceeded`, because
        falling back would prompt for a master password, which a script reading
        stdin from /dev/null turns into a failure that hides the real cause. A
        presence refusal (`unauthorized`, `biometry_unavailable`) is named on
        stderr, then falls back only when a terminal can take the prompt, and
        raises `DaemonRefused` otherwise. Any other refusal (`locked`,
        `untrusted_peer`...) is named on stderr and falls back. Only `get` is routed: the
        daemon returns list items as plain dicts, while `get_items` is contracted
        to return `Item` objects that `onepassword-tools` calls methods on.
        """
        if field is None:
            return None
        try:
            from onepassword_local_search.daemon.client import (
                DaemonClient,
                DaemonFailure,
                DaemonUnavailable,
            )
            from onepassword_local_search.daemon.protocol import ErrorCode
        except ImportError:
            return None
        client = DaemonClient()
        if not client.available():
            return None
        try:
            return client.request("get", {"item_uuid": uuid, "field": field})["value"]
        except DaemonFailure as exc:
            if exc.code == ErrorCode.QUOTA_EXCEEDED:
                raise DaemonQuotaExceeded(exc.message) from exc
            # Only the code and the daemon's message: never anything read.
            print(f"op-local: daemon refused ({exc.code}): {exc.message}", file=sys.stderr)
            if exc.code in (ErrorCode.UNAUTHORIZED, ErrorCode.BIOMETRY_UNAVAILABLE) and not _has_controlling_tty():
                raise DaemonRefused(exc.code, exc.message) from exc
            return None
        except (DaemonUnavailable, KeyError, TypeError):
            return None

    def get(self, uuid, field=None, custom_mapping=None, output=True):
        from_daemon = self._try_daemon(self._resolve_uuid(uuid, custom_mapping), field)
        if from_daemon is not None:
            if output:
                print(from_daemon, end="")
            return from_daemon

        self.ensure_unlocked()
        row = self.storageService.get_item(self._resolve_uuid(uuid, custom_mapping))
        if row is None:
            raise ManagedException(f"No item found with uuid {uuid}")
        encrypted_item = Item(row)
        decryptor = self.accountService.get_decryptor(encrypted_item.vaultId)
        item = decryptor.decrypt_item(encrypted_item)
        decrypted_field = item.get(field, output=output)
        if output:
            print(decrypted_field, end="")
        return decrypted_field

    @staticmethod
    def _text_matches_filter(text, result_filter, filter_operator):
        if result_filter is None:
            return True
        if isinstance(result_filter, str):
            return result_filter in text
        if isinstance(result_filter, list):
            matches = [f in text for f in result_filter]
            operator = filter_operator.lower() if filter_operator else "and"
            if operator not in ("and", "or"):
                operator = "and"
            return all(matches) if operator == "and" else any(matches)
        return False

    def get_items(self, result_fitler=None, filter_operator="AND"):
        """Every readable item whose title matches.

        Only overviews are decrypted here. Details hold the secrets, and listing
        has no business touching them -- that is what keeps thousands of passwords
        out of memory during a search.
        """
        self.ensure_unlocked()
        items = []
        for row in self.storageService.iter_items(
            account_uuids=self.accountService.unlocked_accounts
        ):
            encrypted_item = Item(row)
            if not self.accountService.can_decrypt(encrypted_item):
                continue
            decryptor = self.accountService.get_decryptor(encrypted_item.vaultId)
            item = decryptor.decrypt_item(encrypted_item, part="overview")
            title = item.overview.get("title")
            if title is None:
                continue
            if self._text_matches_filter(title, result_fitler, filter_operator):
                items.append(item)
        return items

    def list(
        self, result_format=None, result_fitler=None, filter_operator="AND", result_encoding=None
    ):
        list_format = result_format if result_format else "{uuid} {title}"
        formatter = SimpleFormatter(output_encoding=result_encoding)
        for item in self.get_items(result_fitler, filter_operator):
            print(formatter.format(list_format, item).strip())

    # -- uuid mapping --------------------------------------------------------

    def mapping(self, subcommand, use_lastpass_uuid=False, verbose=False):
        if subcommand == "list":
            return self.mapping_list(use_lastpass_uuid)
        return getattr(self, "mapping_" + subcommand)(verbose)

    def mapping_update(self, verbose=False):
        """Rebuild the custom-uuid index.

        This is the one read path that must open details, since the custom ids
        live in item fields. It writes to our own database -- version 1.x wrote
        this table inside 1Password's.
        """
        self.ensure_unlocked()
        entries = []
        for row in self.storageService.iter_items(
            account_uuids=self.accountService.unlocked_accounts
        ):
            encrypted_item = Item(row)
            if not self.accountService.can_decrypt(encrypted_item):
                continue
            if verbose:
                print(encrypted_item.uuid)
            decryptor = self.accountService.get_decryptor(encrypted_item.vaultId)
            item = decryptor.decrypt_item(encrypted_item)
            custom_uuid = item.get("UUID", strict=False)
            lastpass_uuid = item.get("LASTPASS_ID", strict=False)
            if custom_uuid:
                entries.append((item.uuid, custom_uuid, lastpass_uuid or None))
        return self.mappingStore.rebuild(entries)

    def mapping_list(self, use_lastpass_uuid=False):
        column = "lpass_uuid" if use_lastpass_uuid else "custom_uuid"
        for entry in self.mappingStore.list_all():
            print("%s <-> %s" % (entry["op_uuid"], entry[column]))

    @staticmethod
    def version():
        from .__version__ import __version__

        print("Version: " + __version__)
