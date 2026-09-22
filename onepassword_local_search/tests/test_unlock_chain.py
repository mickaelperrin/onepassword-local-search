"""Unlocking one account with a master password kept in another.

The request: type only the personal master password, because the business account's
is stored in the personal vault. Anyone holding the first already holds the second,
so reading it from there opens nothing that was not already open.

What must not happen: a chain that silently fails. A stored password goes stale the day
the business password is changed in 1Password and the item is not; the account is then
asked for, like any other, rather than left locked with nothing on screen.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from onepassword_local_search.daemon.protocol import Command
from onepassword_local_search.services.AccountService import AccountService, ChainedUnlock, load_unlock_chains
from onepassword_local_search.services.StorageService import StorageService
from onepassword_local_search.tests.factories.build_fixture_db import ExtraLogin, FixtureSpec, build
from onepassword_local_search.tests.test_daemon_service import build_service, call
from onepassword_local_search.tests.test_unlock import FakeConfig

BASE = FixtureSpec()
ALICE, BOB = BASE.accounts


def chained_fixture(tmp_path_factory, stored_password: str):
    """Alice's personal vault holds a login whose password is (meant to be) Bob's."""
    spec = replace(BASE, extra_logins=(ExtraLogin(ALICE.account_uuid, "1Password Bob", stored_password),))
    manifest = build(spec, tmp_path_factory.mktemp("chain") / "1password.sqlite")
    item_uuid = next(uuid for uuid, item in manifest.items.items() if item["title"] == "1Password Bob")
    return manifest, item_uuid


@pytest.fixture(scope="module")
def chained(tmp_path_factory):
    return chained_fixture(tmp_path_factory, BOB.master_password)


@pytest.fixture(scope="module")
def stale(tmp_path_factory):
    return chained_fixture(tmp_path_factory, "the password Bob had before he changed it")


class Asker:
    """A password prompt that records who it was asked about."""

    def __init__(self, answers: dict[str, str]) -> None:
        self.answers = answers
        self.asked: list[str] = []

    def __call__(self, email: str) -> str:
        self.asked.append(email)
        return self.answers[email]


def accounts_for(manifest, asker):
    return AccountService(StorageService(str(manifest.path)), FakeConfig(manifest.accounts), password_provider=asker)


def right_answers():
    return {ALICE.email: ALICE.master_password, BOB.email: BOB.master_password}


class TestChainedUnlock:
    def test_the_chained_account_is_unlocked_without_being_asked(self, chained):
        manifest, item_uuid = chained
        asker = Asker(right_answers())

        results = accounts_for(manifest, asker).unlock_interactively(chains={BOB.account_uuid: ChainedUnlock(item_uuid)})

        assert [r.ok for r in results] == [True, True]
        assert asker.asked == [ALICE.email]

    def test_the_order_accounts_are_listed_in_does_not_matter(self, chained):
        """The chained account is unlocked last, whatever order it was asked for in:
        its password lives in an account that has to be open first."""
        manifest, item_uuid = chained
        asker = Asker(right_answers())

        results = accounts_for(manifest, asker).unlock_interactively(
            [BOB.account_uuid, ALICE.account_uuid], chains={BOB.account_uuid: ChainedUnlock(item_uuid)}
        )

        assert all(r.ok for r in results)
        assert asker.asked == [ALICE.email]

    def test_the_chained_result_says_how_it_was_unlocked(self, chained):
        manifest, item_uuid = chained
        results = accounts_for(manifest, Asker(right_answers())).unlock_interactively(
            chains={BOB.account_uuid: ChainedUnlock(item_uuid)}
        )

        by_account = {r.account_uuid: r for r in results}
        assert by_account[BOB.account_uuid].chained_from == item_uuid
        assert by_account[ALICE.account_uuid].chained_from is None

    def test_a_stale_stored_password_is_asked_for_instead(self, stale):
        manifest, item_uuid = stale
        asker = Asker(right_answers())

        results = accounts_for(manifest, asker).unlock_interactively(chains={BOB.account_uuid: ChainedUnlock(item_uuid)})

        assert all(r.ok for r in results)
        assert asker.asked == [ALICE.email, BOB.email]

    def test_a_missing_item_is_asked_for_instead(self, chained):
        manifest, _ = chained
        asker = Asker(right_answers())

        results = accounts_for(manifest, asker).unlock_interactively(
            chains={BOB.account_uuid: ChainedUnlock("nosuchitem000000000000000000")}
        )

        assert all(r.ok for r in results)
        assert asker.asked == [ALICE.email, BOB.email]

    def test_a_source_account_left_locked_means_asking(self, chained):
        manifest, item_uuid = chained
        asker = Asker({ALICE.email: "not alice's password", BOB.email: BOB.master_password})

        results = accounts_for(manifest, asker).unlock_interactively(chains={BOB.account_uuid: ChainedUnlock(item_uuid)})

        by_account = {r.account_uuid: r for r in results}
        assert not by_account[ALICE.account_uuid].ok
        assert by_account[BOB.account_uuid].ok
        assert asker.asked == [ALICE.email, BOB.email]

    def test_the_stored_password_never_shows_in_a_result(self, chained):
        manifest, item_uuid = chained
        results = accounts_for(manifest, Asker(right_answers())).unlock_interactively(
            chains={BOB.account_uuid: ChainedUnlock(item_uuid)}
        )

        assert BOB.master_password not in repr(results)


class TestChainFile:
    def test_chains_are_read_from_the_state_file(self, tmp_path):
        path = tmp_path / "unlock-chains.json"
        path.write_text(json.dumps({BOB.account_uuid: {"item_uuid": "abc", "field": "password"}}))

        assert load_unlock_chains(path) == {BOB.account_uuid: ChainedUnlock("abc", "password")}

    def test_no_file_means_no_chains(self, tmp_path):
        assert load_unlock_chains(tmp_path / "absent.json") == {}


class TestDaemonUnlock:
    def test_the_daemon_asks_once_and_audits_the_read_without_the_value(self, chained, tmp_path):
        manifest, item_uuid = chained
        asked = []
        service = build_service(manifest, tmp_path)
        answers = right_answers()
        service.password_prompt = lambda email: asked.append(email) or answers[email]
        (tmp_path / "unlock-chains.json").write_text(
            json.dumps({BOB.account_uuid: {"item_uuid": item_uuid, "field": "password"}})
        )

        outcome = call(service, Command.UNLOCK, client="cli")

        assert asked == [ALICE.email]
        by_account = {a["account_uuid"]: a for a in outcome["accounts"]}
        assert by_account[BOB.account_uuid]["status"] == "unlocked"
        assert by_account[BOB.account_uuid]["via"] == "chain"
        entries = [e for e in service.audit.tail() if e["action"] == "unlock-chain"]
        assert [e["item"] for e in entries] == [item_uuid]
        assert BOB.master_password not in (tmp_path / "audit.log").read_text()


class TestChainCommand:
    """`op-local unlock-chain`, run for real against the chained fixture."""

    @staticmethod
    def op_local(manifest, state_dir, *args):
        import os
        import subprocess
        import sys

        env = {
            **os.environ,
            "OP_LOCAL_STATE_DIR": str(state_dir),
            "OP_LOCAL_RUNTIME_DIR": str(state_dir),
            "ONEPASSWORD_LOCAL_DATABASE_PATH": str(manifest.path),
        }
        return subprocess.run(
            [sys.executable, "-m", "onepassword_local_search", "unlock-chain", *args],
            capture_output=True, text=True, env=env, timeout=60,
        )

    def test_adding_by_email_records_the_chain_and_no_secret(self, chained, tmp_path):
        manifest, item_uuid = chained

        added = self.op_local(manifest, tmp_path, "add", "--account", BOB.email, "--from-item", item_uuid)

        assert added.returncode == 0, added.stderr
        assert load_unlock_chains(tmp_path / "unlock-chains.json") == {BOB.account_uuid: ChainedUnlock(item_uuid)}
        assert BOB.master_password not in (tmp_path / "unlock-chains.json").read_text()
        assert (tmp_path / "unlock-chains.json").stat().st_mode & 0o077 == 0

    def test_listing_then_removing(self, chained, tmp_path):
        manifest, item_uuid = chained
        self.op_local(manifest, tmp_path, "add", "--account", BOB.email, "--from-item", item_uuid)

        listing = self.op_local(manifest, tmp_path, "list")
        removed = self.op_local(manifest, tmp_path, "remove", "--account", BOB.email)

        assert BOB.email in listing.stdout and item_uuid in listing.stdout
        assert removed.returncode == 0, removed.stderr
        assert load_unlock_chains(tmp_path / "unlock-chains.json") == {}

    @pytest.mark.parametrize(
        "account, item, complaint",
        [
            ("nobody@example.invalid", None, "no account"),
            (BOB.email, "nosuchitem000000000000000000", "no item"),
            (ALICE.email, None, "its own"),
        ],
    )
    def test_nonsense_is_refused(self, chained, tmp_path, account, item, complaint):
        manifest, item_uuid = chained

        refused = self.op_local(manifest, tmp_path, "add", "--account", account, "--from-item", item or item_uuid)

        assert refused.returncode != 0
        assert complaint in refused.stderr
        assert not (tmp_path / "unlock-chains.json").exists()


class TestLocalUnlock:
    def test_without_its_daemon_op_local_chains_too(self, chained, tmp_path, monkeypatch):
        """`op-local get` and `onepassword-tools` unlock locally when no daemon answers.
        Without the chain there, a missing daemon would mean both passwords again."""
        from onepassword_local_search.OnePassword import OnePassword

        manifest, item_uuid = chained
        monkeypatch.setenv("OP_LOCAL_STATE_DIR", str(tmp_path))
        (tmp_path / "unlock-chains.json").write_text(json.dumps({BOB.account_uuid: {"item_uuid": item_uuid}}))
        asker = Asker(right_answers())
        local = OnePassword(database_path=str(manifest.path), password_provider=asker)
        local.accountService = AccountService(local.storageService, FakeConfig(manifest.accounts), password_provider=asker)

        local.ensure_unlocked()

        assert asker.asked == [ALICE.email]
        assert set(local.accountService.unlocked_accounts) == {ALICE.account_uuid, BOB.account_uuid}
