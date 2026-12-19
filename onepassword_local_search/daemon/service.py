"""What the daemon does, independent of how it is spoken to.

Kept apart from the socket so the policy -- who may ask, how often, what gets
logged -- can be tested without a server, and so a future transport does not have
to reimplement any of it.

Two shapes of request exist and they are treated very differently. Listing and
searching read *overviews*: titles, URLs, tags, nothing secret, all decrypted once
at unlock and held in memory. Reading a field reads *details*, which is where the
passwords are; those are decrypted one item at a time, on demand, and each one
spends quota and leaves an audit line. That asymmetry is what keeps thousands of
passwords out of the process even while the list is instant.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import Path
from typing import Any, Callable

from onepassword_local_search.daemon import paths
from onepassword_local_search.daemon.audit import AuditLog
from onepassword_local_search.daemon.peers import PeerRegistry
from onepassword_local_search.daemon.protocol import (
    Command,
    ErrorCode,
    NO_KEYS_REQUIRED,
    NON_REFRESHING,
    SECRET_BEARING,
    Request,
)
from onepassword_local_search.daemon.session import DaemonSession, QuotaExceeded, State
from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.macos.biometrics import ABANDON_POLL_S, Biometrics
from onepassword_local_search.macos.enclave import Enclave
from onepassword_local_search.macos.prompt import PromptCancelled, ask_password
from onepassword_local_search.models.Item import Item
from onepassword_local_search.models.categories import category_name

#: `vaults.data.vault_type` for the account's built-in personal vault.
PERSONAL_VAULT_TYPE = "P"

#: What 1Password calls that vault, which depends on the kind of account it belongs
#: to: "Personal" on an individual or family account, "Employee" on a business one.
#: Its stored attributes say "Private" in both cases -- the name it carried before
#: the rename -- so neither can be read off the vault alone.
PERSONAL_VAULT_NAME_BY_ACCOUNT_TYPE = {"B": "Employee"}
PERSONAL_VAULT_NAME_DEFAULT = "Personal"


def _decrypt_vault_name(vault: dict, decryptor, account_type: str | None = None) -> str | None:
    """A vault's display name, as 1Password shows it.

    The built-in personal vault stores "Private" in its attributes, the name it
    carried before the rename, while the app and `op` show "Personal" on an
    individual account and "Employee" on a business one. Measured against 5426 real
    items: 2109 disagreed until the first half of this was applied, 466 more until
    the account type was taken into account.
    """
    if vault.get("vault_type") == PERSONAL_VAULT_TYPE:
        return PERSONAL_VAULT_NAME_BY_ACCOUNT_TYPE.get(
            account_type, PERSONAL_VAULT_NAME_DEFAULT
        )
    attrs = vault.get("enc_attrs")
    if not attrs:
        return None
    try:
        return decryptor.keyring.decrypt_json(attrs).get("name")
    except Exception:
        return None

#: Unicode noncharacters: permanently reserved, never valid for interchange. Six
#: real items carry U+FFFF inside their title -- `op` strips them, JSON consumers
#: disagree about them, and they render as a replacement glyph. Stripped from
#: displayed text only, never from a secret, where an unusual byte may be deliberate.
_NONCHARACTERS = frozenset(
    list(range(0xFDD0, 0xFDF0))
    + [plane * 0x10000 + offset for plane in range(17) for offset in (0xFFFE, 0xFFFF)]
)


#: Invisible characters that carry no meaning of their own and that `op` strips: a
#: line-break hint, an encoding artefact, and a no-break hint. Deliberately NOT the
#: zero-width joiner or non-joiner (U+200C, U+200D), which are load-bearing in Arabic
#: and Indic scripts and in emoji sequences -- dropping those would corrupt real text.
_MEANINGLESS_INVISIBLES = frozenset({0x200B, 0x2060, 0xFEFF})


def _is_droppable(ch: str) -> bool:
    code = ord(ch)
    return (
        code in _NONCHARACTERS
        or code in _MEANINGLESS_INVISIBLES
        or (code < 32 and ch not in "\t\n\r")
    )


def sanitize_text(value):
    """Drop the characters `op` drops, and nothing more.

    Deliberately does NOT trim. An earlier version did, on the theory that the one
    item with a leading zero-width space came back trimmed from `op` -- but that was
    the character being removed, not the string being trimmed. Measuring against
    5426 real items showed `op` preserves ordinary whitespace exactly: 48 titles end
    in a space and 32 `ainfo` values are a single space. Trimming broke all 80.
    """
    if not isinstance(value, str):
        return value
    return "".join(ch for ch in value if not _is_droppable(ch))


from onepassword_local_search.services.AccountService import AccountService, load_unlock_chains
from onepassword_local_search.services.ConfigFileService import ConfigFileService
from onepassword_local_search.services.StorageService import (
    DatabaseAccessDenied,
    StorageService,
    UnsupportedSchemaError,
)
from onepassword_local_search.__version__ import __version__


class DaemonError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class _SealOutcome:
    """What opening the seal gave: accounts reopened, their keys, and how old the seal is."""

    attempted: bool = False
    age: float = 0.0
    dropped: bool = False
    results: list = dataclass_field(default_factory=list)
    working: dict = dataclass_field(default_factory=dict)


class DaemonService:
    def __init__(
        self,
        storage: StorageService | None = None,
        config: ConfigFileService | None = None,
        session: DaemonSession | None = None,
        peers: PeerRegistry | None = None,
        audit: AuditLog | None = None,
        biometrics: Biometrics | None = None,
        password_prompt: Callable[[str], str] | None = None,
        unlock_chains_path: Path | None = None,
        enclave=None,
    ) -> None:
        self.storage = storage or StorageService()
        self.config = config or ConfigFileService()
        self.session = session or DaemonSession()
        self.peers = peers or PeerRegistry(paths.clients_path())
        self.audit = audit or AuditLog(paths.audit_path())
        self.biometrics = biometrics or Biometrics()
        self.password_prompt = password_prompt or ask_password
        # Read at every unlock, so a chain added with the CLI needs no restart.
        self.unlock_chains_path = unlock_chains_path or paths.unlock_chains_path()
        # What survives a restart: the typed accounts' keys, sealed to the Secure Enclave.
        self.enclave = enclave if enclave is not None else Enclave(paths.state_dir(), paths.runtime_dir())
        self._restore_lock = threading.Lock()
        self._overviews: dict[str, Item] = {}
        self._overview_fingerprint: tuple | None = None
        # One authorisation gate per client: its concurrent requests share one prompt.
        self._gates: dict[str, threading.Lock] = {}
        self._gates_lock = threading.Lock()
        # The request being served on this thread may be abandoned; handlers that wait
        # on a human read it from here rather than through nine handler signatures.
        self._request = threading.local()

    # -- dispatch ------------------------------------------------------------

    def handle(self, request: Request, client_name: str, abandoned: threading.Event | None = None) -> Any:
        """Serve one request.

        `abandoned` is set by the transport when the client hangs up. Anything that
        waits on a human -- a Touch ID prompt, a queue behind one -- stops on it,
        because a prompt answered for nobody is one the user sat through for nothing.
        """
        handler = getattr(self, f"_cmd_{request.cmd}", None)
        if handler is None:
            raise DaemonError(ErrorCode.BAD_REQUEST, f"unknown command {request.cmd!r}")

        self._request.abandoned = abandoned
        try:
            if request.cmd not in NO_KEYS_REQUIRED:
                self._require_authorization(client_name, abandoned)
            if request.cmd not in NON_REFRESHING:
                self.session.touch(client_name)

            return handler(request.params, client_name)
        finally:
            self._request.abandoned = None

    def _gate(self, client_name: str) -> threading.Lock:
        with self._gates_lock:
            return self._gates.setdefault(client_name, threading.Lock())

    @staticmethod
    def _acquire_unless_abandoned(lock: threading.Lock, abandoned: threading.Event | None) -> bool:
        while not lock.acquire(timeout=ABANDON_POLL_S):
            if abandoned is not None and abandoned.is_set():
                return False
        return True

    def _require_authorization(self, client_name: str, abandoned: threading.Event | None = None) -> None:
        state = self.session.state_for(client_name)
        if state is State.LOCKED:
            # After a restart, the first request that finds the daemon locked reopens
            # it on one Touch ID -- no ⌘U, no password.
            self._restore_quietly(client_name, abandoned)
            state = self.session.state_for(client_name)
        if state is State.LOCKED:
            raise DaemonError(
                ErrorCode.LOCKED,
                "the daemon holds no keys; unlock it with a master password",
            )
        if state is State.AUTHORIZED:
            return

        # One prompt per client, however many of its requests arrive together.
        # Raycast asks for the items of every account in parallel as it mounts; each
        # used to raise its own Touch ID, one after the other, where the first proves
        # exactly what the second would.
        gate = self._gate(client_name)
        if not self._acquire_unless_abandoned(gate, abandoned):
            raise DaemonError(ErrorCode.UNAUTHORIZED, "the client left before presence was proven")
        try:
            self._prove_presence(client_name, abandoned)
        finally:
            gate.release()

    def _prove_presence(self, client_name: str, abandoned: threading.Event | None) -> None:
        # Checked again under the gate: whoever held it may just have proven presence
        # for every request that was waiting behind it.
        state = self.session.state_for(client_name)
        if state is State.LOCKED:
            raise DaemonError(
                ErrorCode.LOCKED,
                "the daemon holds no keys; unlock it with a master password",
            )
        if state is State.AUTHORIZED:
            return

        # Keys are held; only presence has lapsed. This is the cheap path: about
        # a second of Touch ID, no master password.
        verdict = self.biometrics.authenticate(
            "authorise op-local to read your 1Password items", abandoned=abandoned
        )
        if not verdict.ok:
            if not self.biometrics.usable:
                raise DaemonError(
                    ErrorCode.BIOMETRY_UNAVAILABLE,
                    "no biometric route is available; lock and unlock with the master password",
                )
            raise DaemonError(ErrorCode.UNAUTHORIZED, verdict.detail or "authentication refused")
        self.session.authorize(client_name)

    # -- commands ------------------------------------------------------------

    def _cmd_ping(self, params: dict, client_name: str) -> dict:
        return {"pong": True, "version": __version__}

    def _cmd_status(self, params: dict, client_name: str) -> dict:
        described = self.session.describe(client_name)
        accounts = []
        try:
            for account in self.storage.get_accounts():
                accounts.append(
                    {
                        "account_uuid": account["account_uuid"],
                        "email": account.get("user_email"),
                        "unlocked": bool(
                            self.session.account_service
                            and account["account_uuid"]
                            in self.session.account_service.decryptors
                        ),
                    }
                )
        except DatabaseAccessDenied as exc:
            # Not an ordinary miss: a daemon that lost its Full Disk Access would
            # otherwise answer `status` with no accounts and no reason. No new error
            # code: the Raycast client knows `internal` and shows its message.
            raise DaemonError(ErrorCode.INTERNAL, str(exc)) from exc
        except ManagedException:
            pass
        return {
            **described,
            "client": client_name,
            "accounts": accounts,
            "biometry": self.biometrics.strategy_name,
            "biometry_usable": self.biometrics.usable,
            "generation": self._generation(),
            "sealed_until": self._sealed_until(),
            "version": __version__,
        }

    def _cmd_unlock(self, params: dict, client_name: str) -> dict:
        """Ask for what is missing, in the right order.

        Biometry first: it is cheap, and refusing there costs the user nothing.
        Only then the master password, once per account -- they are not assumed
        to share one, because on the machine this was built for they do not.
        """
        abandoned = getattr(self._request, "abandoned", None)
        try:
            self.storage.assert_schema()
        except UnsupportedSchemaError as exc:
            raise DaemonError(ErrorCode.UNSUPPORTED_SCHEMA, str(exc)) from exc

        accounts = AccountService(self.storage, self.config, password_provider=self._ask)
        seal = self._reopen_from_seal(accounts, abandoned)

        # The seal's Touch ID already proved presence, and a seal that was tried and
        # failed leaves a password to type, which proves it better. Only with no seal
        # at all does the old order stand: biometry first, cheap to refuse.
        if not seal.attempted and self.biometrics.usable:
            verdict = self.biometrics.authenticate("unlock op-local", abandoned=abandoned)
            if not verdict.ok:
                raise DaemonError(ErrorCode.BIOMETRY_FAILED, verdict.detail or "refused")

        chains = load_unlock_chains(self.unlock_chains_path)
        typed: dict[str, bytes] = {}
        try:
            opened = accounts.unlock_interactively(
                params.get("accounts"), chains=chains, on_muk=typed.__setitem__
            )
        except PromptCancelled as exc:
            raise DaemonError(ErrorCode.LOCKED, str(exc)) from exc
        results = seal.results + opened

        self._audit_chained(client_name, results, chains)
        self._reseal(seal, typed)

        if any(r.ok for r in results):
            self.session.adopt(accounts, age_s=0.0 if typed else seal.age)
            self.session.authorize(client_name)
            self._invalidate_overviews()

        return {
            "accounts": [
                {
                    "account_uuid": r.account_uuid,
                    "email": r.email,
                    "status": r.status,
                    "via": "enclave" if r.from_seal else "chain" if r.chained_from else "password",
                    "detail": r.detail,
                    "vaults_opened": r.vaults_opened,
                    "vaults_skipped": len(r.vaults_skipped),
                }
                for r in results
            ]
        }

    def _sealed_until(self) -> float | None:
        sealed_at = self.enclave.sealed_at()
        return sealed_at + self.session.policy.hard_ttl_s if sealed_at is not None else None

    def _reopen_from_seal(self, accounts: AccountService, abandoned) -> "_SealOutcome":
        """Reopen what the Secure Enclave keeps, on one Touch ID."""
        sealed_at = self.enclave.sealed_at()
        if sealed_at is None:
            return _SealOutcome()
        age = time.time() - sealed_at
        if age < 0 or age > self.session.policy.hard_ttl_s:
            # The fifteen-day cadence: past the hard limit the seal is destroyed
            # unopened, and the master password comes back on schedule.
            self.enclave.forget()
            return _SealOutcome()
        kept = self.enclave.open(abandoned)
        if not kept:
            return _SealOutcome(attempted=True, age=age)
        outcome = _SealOutcome(attempted=True, age=age)
        for account_uuid, muk in kept.items():
            result = accounts.unlockService.unlock_account_with_muk(account_uuid, muk)
            if result.ok:
                result.from_seal = True
                accounts.adopt(result)
                outcome.results.append(result)
                outcome.working[account_uuid] = muk
        if len(outcome.working) < len(kept):
            # A key its account has outgrown: its master password was changed. The
            # seal goes; the password typed next seals again.
            self.enclave.forget()
            outcome.dropped = True
        return outcome

    def _reseal(self, seal: "_SealOutcome", typed: dict[str, bytes]) -> None:
        """What was typed is what gets sealed, and a typed password restarts the clock."""
        if typed:
            self.enclave.seal({**seal.working, **typed}, time.time())
        elif seal.dropped and seal.working:
            self.enclave.seal(seal.working, time.time() - seal.age)

    def _restore_quietly(self, client_name: str, abandoned) -> None:
        """Reopen a locked daemon from its seal without asking for anything else."""
        if self.enclave.sealed_at() is None:
            return
        if not self._acquire_unless_abandoned(self._restore_lock, abandoned):
            return
        try:
            if self.session.has_keys:
                return  # a concurrent request got there first
            try:
                self.storage.assert_schema()
            except UnsupportedSchemaError:
                return
            accounts = AccountService(self.storage, self.config, password_provider=self._ask)
            seal = self._reopen_from_seal(accounts, abandoned)
            if not seal.results:
                return
            chains = load_unlock_chains(self.unlock_chains_path)
            opened = accounts.unlock_interactively(chains=chains, ask=False)
            self._audit_chained(client_name, seal.results + opened, chains)
            self._reseal(seal, {})
            self.session.adopt(accounts, age_s=seal.age)
            # The enclave's Touch ID is this client's proof of presence.
            self.session.authorize(client_name)
            self._invalidate_overviews()
        finally:
            self._restore_lock.release()

    def _audit_chained(self, client_name: str, results, chains) -> None:
        for result in results:
            if result.chained_from:
                # A master password read out of an item is a secret read like any
                # other: it leaves a line, and never the value.
                self.audit.record(
                    client=client_name,
                    action="unlock-chain",
                    item_uuid=result.chained_from,
                    field=chains[result.account_uuid].field,
                    account_uuid=result.account_uuid,
                )

    def _ask(self, email: str) -> str:
        return self.password_prompt(email)

    def _cmd_lock(self, params: dict, client_name: str) -> dict:
        # An explicit lock means "forget": the seal goes too, or a restart would undo it.
        self.enclave.forget()
        self.session.lock()
        self._invalidate_overviews()
        return {"locked": True}

    def _cmd_accounts(self, params: dict, client_name: str) -> list[dict]:
        service = self.session.account_service
        return [
            {
                "account_uuid": account["account_uuid"],
                "email": account.get("user_email"),
                "user_uuid": account.get("user_uuid"),
                "unlocked": bool(service and account["account_uuid"] in service.decryptors),
            }
            for account in self.storage.get_accounts()
        ]

    def _cmd_vaults(self, params: dict, client_name: str) -> list[dict]:
        service = self._account_service()
        wanted = params.get("account_uuids")
        account_types = self._account_types()
        vaults = []
        for vault in self.storage.get_vaults():
            account_uuid = vault["account_uuid"]
            if wanted and account_uuid not in wanted:
                continue
            if account_uuid not in service.decryptors:
                continue
            decryptor = service.decryptors[account_uuid]
            if not decryptor.keyring.has(f"vault:{vault['vault_uuid']}"):
                continue
            vaults.append(
                {
                    "id": vault["vault_uuid"],
                    "name": _decrypt_vault_name(vault, decryptor, account_types.get(account_uuid))
                    or vault["vault_uuid"],
                    "account_uuid": account_uuid,
                    "type": vault.get("vault_type"),
                }
            )
        return sorted(vaults, key=lambda v: (v["name"] or "").lower())

    def _cmd_items(self, params: dict, client_name: str) -> dict:
        service = self._account_service()
        wanted = params.get("account_uuids")
        vault_filter = params.get("vault_uuid")

        self._ensure_overviews()
        items = []
        skipped: set[str] = set()
        for item in self._overviews.values():
            if wanted and item.accountUuid not in wanted:
                continue
            if vault_filter and item.vaultId != vault_filter:
                continue
            items.append(self._as_list_item(item, service))

        return {
            "items": items,
            # Non-empty means the answer is partial and the caller must fall back
            # rather than believe a short list. A silently truncated list reads to
            # the user as "half my passwords disappeared".
            "skipped_vaults": sorted(skipped | self._unreadable_vaults(service)),
            "generation": self._generation(),
        }

    def _cmd_get(self, params: dict, client_name: str) -> dict:
        item_uuid = params.get("item_uuid")
        if not item_uuid:
            raise DaemonError(ErrorCode.BAD_REQUEST, "item_uuid is required")
        field = params.get("field")
        item = self._load_item(item_uuid, params.get("account_uuid"))

        if not field:
            # No field named: hand back metadata only. Details stay shut, so this
            # costs neither quota nor an audit line.
            service = self._account_service()
            service.get_decryptor(item.vaultId).decrypt_item(item, part="overview")
            return {"item": self._as_list_item(item, service)}

        self._spend(client_name)
        service = self._account_service()
        service.get_decryptor(item.vaultId).decrypt_item(item, part="full")
        try:
            value = item.get(field, strict=True, output=False)
        except ManagedException as exc:
            self._log(client_name, Command.GET, item, field, "not_found")
            raise DaemonError(ErrorCode.NOT_FOUND, str(exc)) from exc
        self._log(client_name, Command.GET, item, field, "ok")
        return {"value": value}

    def _cmd_totp(self, params: dict, client_name: str) -> dict:
        item_uuid = params.get("item_uuid")
        if not item_uuid:
            raise DaemonError(ErrorCode.BAD_REQUEST, "item_uuid is required")
        item = self._load_item(item_uuid, params.get("account_uuid"))

        self._spend(client_name)
        service = self._account_service()
        service.get_decryptor(item.vaultId).decrypt_item(item, part="full")
        try:
            code = item.get_totp()
        except ManagedException as exc:
            self._log(client_name, Command.TOTP, item, "totp", "not_found")
            raise DaemonError(ErrorCode.NOT_FOUND, str(exc)) from exc
        self._log(client_name, Command.TOTP, item, "totp", "ok")
        return {"code": code, "seconds_remaining": 30 - int(time.time()) % 30}

    # -- helpers -------------------------------------------------------------

    def _account_types(self) -> dict[str, str | None]:
        """`accounts.data.account_type`, which decides what the personal vault is called."""
        return {a["account_uuid"]: a.get("account_type") for a in self.storage.get_accounts()}

    def _account_service(self) -> AccountService:
        service = self.session.account_service
        if service is None:
            raise DaemonError(ErrorCode.LOCKED, "the daemon holds no keys")
        return service

    def _spend(self, client_name: str) -> None:
        try:
            self.session.spend_secret(client_name)
        except QuotaExceeded as exc:
            # Force presence again rather than merely refusing: the point is that
            # a bulk read cannot continue quietly.
            self.session.client(client_name).deauthorize()
            raise DaemonError(ErrorCode.QUOTA_EXCEEDED, str(exc)) from exc

    def _log(self, client_name: str, action: str, item: Item, field: str | None, outcome: str) -> None:
        self.audit.record(
            client=client_name,
            action=action,
            item_uuid=item.uuid,
            field=field,
            account_uuid=item.accountUuid,
            outcome=outcome,
        )

    def _load_item(self, item_uuid: str, account_uuid: str | None) -> Item:
        row = self.storage.get_item(item_uuid, account_uuid)
        if row is None:
            raise DaemonError(ErrorCode.NOT_FOUND, f"no item with uuid {item_uuid}")
        item = Item(row)
        service = self._account_service()
        if not service.can_decrypt(item):
            raise DaemonError(
                ErrorCode.NOT_FOUND,
                f"item {item_uuid} lives in a vault this daemon has not unlocked",
            )
        return item

    def _generation(self) -> str:
        try:
            return "-".join(str(part) for part in self.storage.fingerprint())
        except Exception:
            return "unknown"

    def _invalidate_overviews(self) -> None:
        self._overviews = {}
        self._overview_fingerprint = None

    def _ensure_overviews(self) -> None:
        """Decrypt every readable overview once, and again when the database moves.

        1Password writes to the database constantly, so a cache that never
        expired would quietly serve a stale list. `data_version` changes on any
        other connection's commit, which is what makes this cheap to check.
        """
        service = self._account_service()
        fingerprint = self.storage.fingerprint()
        if self._overviews and fingerprint == self._overview_fingerprint:
            return

        overviews: dict[str, Item] = {}
        for row in self.storage.iter_items(account_uuids=service.unlocked_accounts):
            item = Item(row)
            if not service.can_decrypt(item):
                continue
            try:
                service.get_decryptor(item.vaultId).decrypt_item(item, part="overview")
            except ManagedException:
                continue
            overviews[item.uuid] = item
        self._overviews = overviews
        self._overview_fingerprint = fingerprint

    def _unreadable_vaults(self, service: AccountService) -> set[str]:
        unreadable = set()
        for vault in self.storage.get_vaults():
            account_uuid = vault["account_uuid"]
            if account_uuid not in service.decryptors:
                continue
            if not service.decryptors[account_uuid].keyring.has(f"vault:{vault['vault_uuid']}"):
                unreadable.add(vault["vault_uuid"])
        return unreadable

    @staticmethod
    def _urls(overview: dict) -> list[dict]:
        """Reproduce `op`'s url list from the overview.

        Measured against 5426 items rather than guessed: `op` emits one entry per
        element of `overview.URLs`, carrying its label when it has one, and marks
        `primary` on the entries whose href equals `overview.url`. It does not
        deduplicate -- one real item has the same href twice, both primary -- so
        neither do we, or the two sources would disagree on that item.

        An overview with a bare `url` and no `URLs` still yields one primary entry.
        """
        # Missing and empty are the same thing here, and treating them alike is what
        # makes the comparison below come out the way `op` does on items whose href
        # is blank.
        primary = overview.get("url") or ""
        entries = overview.get("URLs")

        if isinstance(entries, list) and entries:
            urls = []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                href = entry.get("u") or ""
                label = sanitize_text(entry.get("l"))
                # An entry with neither is nothing at all. But an entry with only a
                # label is real: four items store their address in the label and
                # leave the href blank, and `op` emits those with `href: ""` rather
                # than dropping them.
                if not href and not label:
                    continue
                url = {"href": href, "primary": href == primary}
                if label:
                    url["label"] = label
                urls.append(url)
            return urls

        return [{"href": primary, "primary": True}] if primary else []

    def _as_list_item(self, item: Item, service: AccountService) -> dict:
        """Shaped like the extension's `ListItem`, field for field."""
        overview = item.overview or {}
        # `op` omits the key rather than sending an empty string, and the extension
        # weights this field at 0.8 in its search index -- an empty string there
        # would be a token that matches nothing but still differs from `op`.
        ainfo = sanitize_text(overview.get("ainfo")) or None

        return {
            "id": item.uuid,
            "title": sanitize_text(overview.get("title")),
            "additional_information": ainfo,
            "category": category_name(item.categoryUuid),
            "favorite": bool(item.isFavorite),
            "tags": [sanitize_text(tag) for tag in (overview.get("tags") or [])],
            "urls": self._urls(overview),
            "vault": {"id": item.vaultId, "name": self._vault_name(item, service)},
            "account_uuid": item.accountUuid,
            # Presence only, read from the overview: the passkey itself (its private
            # key) lives in the details, which listing never opens. secrets-decoupling
            # counts the passkeys left in 1Password with it; `op` does not show them.
            "passkey": bool(overview.get("passkey")),
        }

    def _vault_name(self, item: Item, service: AccountService) -> str:
        cached = getattr(self, "_vault_names", None)
        if cached is None or self._vault_names_fingerprint != self._overview_fingerprint:
            cached = {}
            account_types = self._account_types()
            for vault in self.storage.get_vaults():
                account_uuid = vault["account_uuid"]
                if account_uuid not in service.decryptors:
                    continue
                decryptor = service.decryptors[account_uuid]
                if not decryptor.keyring.has(f"vault:{vault['vault_uuid']}"):
                    continue
                name = _decrypt_vault_name(vault, decryptor, account_types.get(account_uuid))
                if name:
                    cached[vault["vault_uuid"]] = name
            self._vault_names = cached
            self._vault_names_fingerprint = self._overview_fingerprint
        return cached.get(item.vaultId) or item.vaultId
