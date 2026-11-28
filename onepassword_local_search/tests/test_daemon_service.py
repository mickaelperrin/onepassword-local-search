"""The daemon's behaviour end to end, including over a real socket.

Uses the synthetic fixture, so it needs no 1Password account and no password
prompt. Biometrics and the password dialog are replaced by stubs -- everything
else, including the socket, is the real thing.
"""

from __future__ import annotations

import asyncio
import shutil
import socket
import tempfile
import threading
from pathlib import Path

import pytest

from onepassword_local_search.daemon.audit import AuditLog
from onepassword_local_search.daemon.client import DaemonClient, DaemonFailure
from onepassword_local_search.daemon.peers import PeerRegistry
from onepassword_local_search.daemon.protocol import Command, ErrorCode, Request
from onepassword_local_search.daemon.server import Server
from onepassword_local_search.daemon.service import DaemonError, DaemonService
from onepassword_local_search.daemon.session import DaemonSession, LockPolicy, QuotaPolicy
from onepassword_local_search.macos.biometrics import Verdict
from onepassword_local_search.macos.enclave import NoEnclave
from onepassword_local_search.models.Item import Item
from onepassword_local_search.services.ConfigFileService import ConfigFileService
from onepassword_local_search.services.StorageService import StorageService
from onepassword_local_search.tests.test_unlock import FakeConfig


class StubBiometrics:
    def __init__(self, ok: bool = True, usable: bool = True) -> None:
        self.ok = ok
        self._usable = usable
        self.calls = 0
        self.strategy_name = "stub"

    @property
    def usable(self) -> bool:
        return self._usable

    def authenticate(self, reason: str, abandoned=None) -> Verdict:
        self.calls += 1
        return Verdict(self.ok, "stub", "" if self.ok else "refused")


def build_service(fixture_db, tmp_path, *, policy=None, biometrics=None, enclave=None):
    storage = StorageService(str(fixture_db.path))
    passwords = {a.email: a.master_password for a in fixture_db.accounts}
    service = DaemonService(
        storage=storage,
        config=FakeConfigWithShorthand(fixture_db.accounts),
        session=DaemonSession(policy=policy or LockPolicy()),
        peers=PeerRegistry(tmp_path / "clients.json"),
        audit=AuditLog(tmp_path / "audit.log"),
        biometrics=biometrics or StubBiometrics(),
        password_prompt=lambda email: passwords[email],
        # Never the real state directory: that one will hold the user's own chains.
        unlock_chains_path=tmp_path / "unlock-chains.json",
        # Never the real Secure Enclave: every open would wait on a finger.
        enclave=enclave if enclave is not None else NoEnclave(),
    )
    return service


class FakeConfigWithShorthand(FakeConfig):
    def get_shorthand_from_account_uuid(self, account_uuid):
        return account_uuid


def call(service, cmd, params=None, client="cli"):
    return service.handle(Request(id=1, cmd=cmd, params=params or {}), client)


class TestAuthorizationGate:
    def test_before_unlocking_everything_is_locked(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        with pytest.raises(DaemonError) as caught:
            call(service, Command.ITEMS)
        assert caught.value.code == ErrorCode.LOCKED

    def test_ping_and_status_work_while_locked(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        assert call(service, Command.PING)["pong"] is True
        assert call(service, Command.STATUS)["state"] == "locked"

    def test_unlocking_opens_both_accounts(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        result = call(service, Command.UNLOCK)
        assert all(a["status"] == "unlocked" for a in result["accounts"])
        assert call(service, Command.STATUS)["state"] == "authorized"

    def test_idling_asks_for_biometry_not_a_password(self, fixture_db, tmp_path):
        """The heart of the model: after ten minutes you touch a sensor."""
        biometrics = StubBiometrics()
        service = build_service(fixture_db, tmp_path, biometrics=biometrics)
        call(service, Command.UNLOCK)
        before = biometrics.calls

        service.session.client("cli").deauthorize()
        call(service, Command.ITEMS)

        assert biometrics.calls == before + 1
        assert service.session.state_for("cli").value == "authorized"

    def test_a_refused_prompt_refuses_the_request(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path, biometrics=StubBiometrics())
        call(service, Command.UNLOCK)
        service.biometrics.ok = False
        service.session.client("cli").deauthorize()
        with pytest.raises(DaemonError) as caught:
            call(service, Command.ITEMS)
        assert caught.value.code == ErrorCode.UNAUTHORIZED

    def test_an_unknown_command_is_named(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        with pytest.raises(DaemonError) as caught:
            call(service, "nonsense")
        assert caught.value.code == ErrorCode.BAD_REQUEST


class TestReads:
    @pytest.fixture
    def unlocked(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        call(service, Command.UNLOCK)
        return service

    def test_items_are_listed_in_the_extension_shape(self, fixture_db, unlocked):
        payload = call(unlocked, Command.ITEMS)
        assert payload["items"]
        sample = payload["items"][0]
        assert set(sample) == {
            "id", "title", "additional_information", "category", "favorite",
            "tags", "urls", "vault", "account_uuid", "passkey",
        }
        assert set(sample["vault"]) == {"id", "name"}

    def test_the_listing_excludes_the_trash(self, fixture_db, unlocked):
        listed = {item["id"] for item in call(unlocked, Command.ITEMS)["items"]}
        archived = {u for u, i in fixture_db.items.items() if i["state"] != 0}
        assert not (listed & archived)

    def test_unreadable_vaults_are_declared_not_hidden(self, fixture_db, unlocked):
        """A short list that says nothing reads to the user as lost passwords."""
        payload = call(unlocked, Command.ITEMS)
        assert set(payload["skipped_vaults"]) == set(fixture_db.orphan_vaults)

    def test_listing_never_decrypts_a_secret(self, fixture_db, unlocked):
        """Details hold the passwords; a list has no business opening them."""
        call(unlocked, Command.ITEMS)
        assert all(item.details == {} for item in unlocked._overviews.values())

    def test_vaults_are_named(self, fixture_db, unlocked):
        vaults = call(unlocked, Command.VAULTS)
        assert vaults
        assert all(v["name"] and v["id"] for v in vaults)

    def test_get_without_a_field_returns_metadata_only(self, fixture_db, unlocked):
        item_uuid = next(iter(fixture_db.active_items()))
        result = call(unlocked, Command.GET, {"item_uuid": item_uuid})
        assert "value" not in result
        assert result["item"]["id"] == item_uuid

    def test_get_with_a_field_returns_the_secret(self, fixture_db, unlocked):
        item_uuid, expected = next(iter(fixture_db.active_items().items()))
        result = call(unlocked, Command.GET, {"item_uuid": item_uuid, "field": "password"})
        assert result["value"] == expected["password"]

    def test_an_unknown_item_is_named(self, fixture_db, unlocked):
        with pytest.raises(DaemonError) as caught:
            call(unlocked, Command.GET, {"item_uuid": "nope", "field": "password"})
        assert caught.value.code == ErrorCode.NOT_FOUND

    def test_a_missing_field_is_named(self, fixture_db, unlocked):
        item_uuid = next(iter(fixture_db.active_items()))
        with pytest.raises(DaemonError) as caught:
            call(unlocked, Command.GET, {"item_uuid": item_uuid, "field": "nosuchfield"})
        assert caught.value.code == ErrorCode.NOT_FOUND


class TestQuotaAndAudit:
    def test_a_bulk_read_hits_the_ceiling_and_reverts_to_unauthorized(self, fixture_db, tmp_path):
        """The property a time window cannot give you: draining is bounded."""
        policy = LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=3, max_secrets_per_minute=99))
        service = build_service(fixture_db, tmp_path, policy=policy)
        call(service, Command.UNLOCK)
        uuids = list(fixture_db.active_items())[:10]

        served = 0
        for item_uuid in uuids:
            try:
                call(service, Command.GET, {"item_uuid": item_uuid, "field": "password"})
                served += 1
            except DaemonError as exc:
                assert exc.code == ErrorCode.QUOTA_EXCEEDED
                break
        assert served == 3
        assert service.session.state_for("cli").value == "unauthorized"

    def test_metadata_reads_do_not_spend_quota(self, fixture_db, tmp_path):
        policy = LockPolicy(quota=QuotaPolicy(max_secrets_per_auth=1, max_secrets_per_minute=99))
        service = build_service(fixture_db, tmp_path, policy=policy)
        call(service, Command.UNLOCK)
        for _ in range(5):
            call(service, Command.ITEMS)
        assert service.session.describe("cli")["secrets_remaining"] == 1

    def test_every_secret_read_leaves_a_trace(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        call(service, Command.UNLOCK)
        item_uuid, expected = next(iter(fixture_db.active_items().items()))
        call(service, Command.GET, {"item_uuid": item_uuid, "field": "password"})

        entries = service.audit.tail()
        assert entries[-1]["item"] == item_uuid
        assert entries[-1]["outcome"] == "ok"
        assert expected["password"] not in (tmp_path / "audit.log").read_text()

    def test_metadata_reads_leave_no_trace(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        call(service, Command.UNLOCK)
        call(service, Command.ITEMS)
        assert service.audit.tail() == []


def wait_until_listening(socket_path: Path, attempts: int = 250, pause: float = 0.02) -> bool:
    """Wait for a server to accept connections, not merely for its socket file to exist.

    `bind` creates the file; `listen` comes after. A client arriving between the two is
    refused (ECONNREFUSED), which made the fixture below fail now and then.
    """
    for _ in range(attempts):
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.connect(str(socket_path))
            return True
        except OSError:
            threading.Event().wait(pause)
        finally:
            probe.close()
    return False


class TestWaitUntilListening:
    def test_a_bound_socket_that_does_not_listen_yet_is_not_ready(self, tmp_path):
        short_dir = Path(tempfile.mkdtemp(prefix="opl-", dir="/tmp"))
        path = short_dir / "d.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(path))

            assert path.exists()  # what the old wait took for "ready"
            assert not wait_until_listening(path, attempts=3, pause=0.001)

            server.listen()
            assert wait_until_listening(path, attempts=3, pause=0.001)
        finally:
            server.close()
            shutil.rmtree(short_dir, ignore_errors=True)

    def test_a_missing_socket_is_not_ready(self, tmp_path):
        assert not wait_until_listening(tmp_path / "nope.sock", attempts=2, pause=0.001)


class TestOverSocket:
    """The same service, reached the way Raycast will reach it."""

    @pytest.fixture
    def running(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        token = service.peers.enroll("raycast")
        # NOT under tmp_path: `sun_path` is capped at 104 bytes on Darwin and
        # pytest's temp directories blow through it. This is the same constraint
        # that dictates the production socket lives at ~/.op-local/daemon.sock
        # rather than under Application Support.
        short_dir = Path(tempfile.mkdtemp(prefix="opl-", dir="/tmp"))
        socket_path = short_dir / "d.sock"
        server = Server(service=service, socket_path=socket_path)

        loop = asyncio.new_event_loop()
        ready = threading.Event()

        def run():
            asyncio.set_event_loop(loop)
            loop.call_soon(ready.set)
            loop.run_until_complete(server.serve())

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        ready.wait(timeout=5)
        assert wait_until_listening(socket_path), "the server never started listening"

        yield socket_path, token, service

        loop.call_soon_threadsafe(server.stop)
        thread.join(timeout=5)
        loop.close()
        shutil.rmtree(short_dir, ignore_errors=True)

    def test_an_enrolled_client_is_served(self, running):
        socket_path, token, _ = running
        client = DaemonClient(socket_path=socket_path, token=token)
        assert client.request(Command.PING)["pong"] is True

    def test_an_unenrolled_client_is_refused(self, running):
        """Socket permissions stop other users; enrolment stops other programs."""
        socket_path, _, _ = running
        client = DaemonClient(socket_path=socket_path, token="forged")
        with pytest.raises(DaemonFailure) as caught:
            client.request(Command.PING)
        assert caught.value.code == ErrorCode.UNTRUSTED_PEER

    def test_the_socket_is_not_readable_by_others(self, running):
        socket_path, _, _ = running
        assert socket_path.stat().st_mode & 0o077 == 0

    def test_a_full_cycle_works_over_the_wire(self, fixture_db, running):
        socket_path, token, _ = running
        client = DaemonClient(socket_path=socket_path, token=token, timeout=30)
        client.request(Command.UNLOCK)
        payload = client.request(Command.ITEMS)
        assert payload["items"]

        item_uuid, expected = next(iter(fixture_db.active_items().items()))
        value = client.request(Command.GET, {"item_uuid": item_uuid, "field": "password"})
        assert value["value"] == expected["password"]

        assert client.request(Command.LOCK)["locked"] is True
        with pytest.raises(DaemonFailure) as caught:
            client.request(Command.ITEMS)
        assert caught.value.code == ErrorCode.LOCKED

    def test_authorisation_does_not_cross_clients(self, running):
        """Raycast unlocking must not hand a terminal an open door."""
        socket_path, raycast_token, service = running
        other_token = service.peers.enroll("terminal")

        DaemonClient(socket_path=socket_path, token=raycast_token, timeout=30).request(Command.UNLOCK)
        assert service.session.state_for("raycast").value == "authorized"
        assert service.session.state_for("terminal").value == "unauthorized"

    def test_a_malformed_line_does_not_kill_the_connection(self, running):
        import socket as socketlib

        socket_path, token, _ = running
        connection = socketlib.socket(socketlib.AF_UNIX, socketlib.SOCK_STREAM)
        connection.settimeout(5)
        connection.connect(str(socket_path))
        try:
            connection.sendall(b"{not json\n")
            first = connection.recv(65536)
            assert b"bad_request" in first
            # the same connection must still be usable
            connection.sendall(
                b'{"id":2,"v":1,"cmd":"ping","token":"' + token.encode() + b'"}\n'
            )
            assert b"pong" in connection.recv(65536)
        finally:
            connection.close()


class TestOpParity:
    """Behaviours discovered by diffing 5426 real items against `op`.

    Each of these was a divergence before it was a rule, so each is pinned here
    rather than left to be rediscovered the next time the projection is touched.
    """

    def test_urls_reproduce_ops_shape(self):
        """One entry per `URLs` element, labelled, primary where it matches `url`."""
        overview = {
            "url": "https://example.test",
            "URLs": [
                {"u": "https://example.test", "l": "site web"},
                {"u": "https://other.test", "l": "admin"},
            ],
        }
        assert DaemonService._urls(overview) == [
            {"href": "https://example.test", "primary": True, "label": "site web"},
            {"href": "https://other.test", "primary": False, "label": "admin"},
        ]

    def test_a_bare_url_still_yields_one_primary(self):
        assert DaemonService._urls({"url": "https://example.test"}) == [
            {"href": "https://example.test", "primary": True}
        ]

    def test_no_url_yields_nothing(self):
        assert DaemonService._urls({}) == []

    def test_duplicates_are_kept(self):
        """`op` does not deduplicate -- one real item carries the same href twice,
        both primary. Deduplicating here would make the two sources disagree."""
        overview = {
            "url": "https://example.test",
            "URLs": [{"u": "https://example.test"}, {"u": "https://example.test"}],
        }
        urls = DaemonService._urls(overview)
        assert len(urls) == 2
        assert all(url["primary"] for url in urls)

    def test_a_label_is_omitted_rather_than_empty(self):
        urls = DaemonService._urls({"url": "https://a.test", "URLs": [{"u": "https://a.test", "l": ""}]})
        assert "label" not in urls[0]

    def test_noncharacters_are_stripped_from_displayed_text(self):
        """Six real titles carry U+FFFF, a permanently reserved noncharacter that
        `op` strips and that renders as a replacement glyph."""
        from onepassword_local_search.daemon.service import sanitize_text

        assert sanitize_text("g￿en￿ere") == "genere"
        assert sanitize_text("﷐abc￾") == "abc"

    def test_ordinary_text_is_returned_untouched(self):
        from onepassword_local_search.daemon.service import sanitize_text

        for value in ("généré", "tab\there", "line\nbreak", ""):
            assert sanitize_text(value) == value

    def test_whitespace_is_preserved_exactly(self):
        """`op` does not trim. 48 real titles end in a space and 32 `ainfo` values
        are a single space; an earlier version trimmed and broke all 80."""
        from onepassword_local_search.daemon.service import sanitize_text

        assert sanitize_text("API key ") == "API key "
        assert sanitize_text(" ") == " "
        assert sanitize_text("  leading") == "  leading"

    def test_the_personal_vault_is_named_by_account_type(self, fixture_db, tmp_path):
        """Its stored attributes say "Private" in both cases, the name it carried
        before the rename. 1Password shows "Personal" on an individual account and
        "Employee" on a business one, so the vault alone cannot tell you."""
        service = build_service(fixture_db, tmp_path)
        call(service, Command.UNLOCK)
        types = {a.account_uuid: a.account_type for a in fixture_db.accounts}
        assert set(types.values()) == {"I", "B"}, "the fixture must carry one of each"

        personal = [
            v for v in call(service, Command.VAULTS)
            if fixture_db.vaults[v["id"]]["type"] == "P"
        ]
        assert personal, "the fixture must contain a personal vault"
        for vault in personal:
            expected = "Employee" if types[vault["account_uuid"]] == "B" else "Personal"
            assert vault["name"] == expected

    def test_a_zero_width_space_is_stripped(self):
        """One real item carries a leading U+200B that `op` returns trimmed."""
        from onepassword_local_search.daemon.service import sanitize_text

        assert sanitize_text("\u200bJUSTVITRINE") == "JUSTVITRINE"

    def test_meaningful_invisibles_survive(self):
        """The zero-width joiner is load-bearing in emoji sequences and in Arabic and
        Indic scripts; stripping it with the rest would corrupt real text."""
        from onepassword_local_search.daemon.service import sanitize_text

        family = "\U0001F468\u200d\U0001F469"
        assert sanitize_text(family) == family

    def test_an_empty_additional_information_becomes_null(self, fixture_db, tmp_path):
        """`op` omits the key; an empty string would be a search token that matches
        nothing yet still differs from `op`."""
        service = build_service(fixture_db, tmp_path)
        call(service, Command.UNLOCK)
        item = Item({"item_uuid": "x", "vault_uuid": "v", "account_uuid": "a"})
        item.overview = {"title": "t", "ainfo": ""}
        assert service._as_list_item(item, service.session.account_service)["additional_information"] is None

    def test_an_entry_whose_address_is_in_the_label_is_kept(self):
        """Four real items leave the href blank and put the address in the label.
        `op` emits those with `href: ""`; dropping them made us list no url where
        `op` listed one."""
        overview = {"URLs": [{"u": "", "l": "https://www.shopify.com/fr"}]}
        assert DaemonService._urls(overview) == [
            {"href": "", "primary": True, "label": "https://www.shopify.com/fr"}
        ]

    def test_an_entirely_empty_entry_is_dropped(self):
        assert DaemonService._urls({"URLs": [{}, {"u": "", "l": ""}]}) == []


class TestPasskeyPresence:
    """secrets-decoupling counts the passkeys left in 1Password. `op item get` does not
    show them; the overview carries their public half (`credentialId`, `rpId`,
    `userHandle`), the private key stays in the details."""

    def test_an_overview_passkey_is_reported_as_present(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        call(service, Command.UNLOCK)
        item = Item({"item_uuid": "x", "vault_uuid": "v", "account_uuid": "a"})
        item.overview = {"title": "t", "passkey": {"credentialId": "c", "rpId": "r", "userHandle": "u"}}
        listed = service._as_list_item(item, service.session.account_service)
        assert listed["passkey"] is True
        assert "credentialId" not in str(listed)

    def test_no_passkey_is_reported_as_absent(self, fixture_db, tmp_path):
        service = build_service(fixture_db, tmp_path)
        call(service, Command.UNLOCK)
        item = Item({"item_uuid": "x", "vault_uuid": "v", "account_uuid": "a"})
        item.overview = {"title": "t"}
        assert service._as_list_item(item, service.session.account_service)["passkey"] is False
