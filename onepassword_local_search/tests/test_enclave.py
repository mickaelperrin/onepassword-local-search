"""Surviving a restart with a Touch ID instead of a master password.

The request: after a reboot, Touch ID alone. `spikes/spike_secure_enclave.swift`
measured the route that needs no provisioning profile -- a CryptoKit key inside the
Secure Enclave, usable only with the currently enrolled fingers, whose opaque blob
the daemon stores itself instead of a keychain item. What the enclave seals is the
Master Unlock Key of every account whose password was typed; the others reopen
through their unlock chain.

Three rules keep this from being weaker than what it replaces:

- only what was typed is sealed -- a chained account reopens through its chain;
- the fifteen-day cadence holds: the seal dies with the hard limit, and on any
  explicit `lock`, so the master password still comes back on schedule;
- a failure is never silent: a cancelled Touch ID, a changed finger or a changed
  master password all fall back to asking, and a stale seal is replaced.

The helper itself needs a finger for every `open`, so these tests drive the policy
through a stand-in enclave; the real one is exercised by `TestHelper` up to the
point where only a human can go on.
"""

from __future__ import annotations

import pytest

from onepassword_local_search.services.StorageService import StorageService
from onepassword_local_search.services.UnlockService import UnlockService
from onepassword_local_search.tests.test_unlock import FakeConfig


@pytest.fixture
def unlock_service(fixture_db):
    return UnlockService(StorageService(str(fixture_db.path)), FakeConfig(fixture_db.accounts))


class TestUnlockingFromAKey:
    def test_the_key_handed_out_at_unlock_reopens_the_account(self, fixture_db, unlock_service):
        alice = fixture_db.accounts[0]
        kept = {}

        by_password = unlock_service.unlock_account(
            alice.account_uuid, alice.master_password, on_muk=lambda account, muk: kept.update({account: muk})
        )
        by_key = unlock_service.unlock_account_with_muk(alice.account_uuid, kept[alice.account_uuid])

        assert by_password.ok and by_key.ok
        assert by_key.vaults_opened == by_password.vaults_opened

    def test_a_key_that_no_longer_opens_the_account_is_called_stale(self, fixture_db, unlock_service):
        """What a sealed key becomes once the master password is changed in 1Password."""
        alice = fixture_db.accounts[0]

        result = unlock_service.unlock_account_with_muk(alice.account_uuid, bytes(32))

        assert result.status == "stale_key"

    def test_no_key_is_handed_out_for_a_wrong_password(self, fixture_db, unlock_service):
        alice = fixture_db.accounts[0]
        kept = {}

        unlock_service.unlock_account(alice.account_uuid, "wrong", on_muk=lambda account, muk: kept.update({account: muk}))

        assert kept == {}


# -- the daemon's policy, against a stand-in enclave ---------------------------------

import json  # noqa: E402
import time  # noqa: E402

from onepassword_local_search.daemon.protocol import Command, ErrorCode  # noqa: E402
from onepassword_local_search.daemon.service import DaemonError  # noqa: E402
from onepassword_local_search.tests.test_daemon_service import build_service, call  # noqa: E402
from onepassword_local_search.tests.test_unlock_chain import (  # noqa: E402
    ALICE,
    BOB,
    chained_fixture,
    right_answers,
)


class FakeEnclave:
    """Keeps what it is given; `open` stands for one Touch ID, answered or refused."""

    def __init__(self) -> None:
        self.kept: dict[str, bytes] | None = None
        self.at: float | None = None
        self.opens = 0
        self.refuse = False

    def available(self) -> bool:
        return True

    def sealed_at(self) -> float | None:
        return self.at if self.kept is not None else None

    def seal(self, muks: dict[str, bytes], sealed_at: float) -> None:
        self.kept, self.at = dict(muks), sealed_at

    def open(self, abandoned=None) -> dict[str, bytes] | None:
        self.opens += 1
        return None if self.refuse or self.kept is None else dict(self.kept)

    def forget(self) -> None:
        self.kept = self.at = None


@pytest.fixture(scope="module")
def chained(tmp_path_factory):
    return chained_fixture(tmp_path_factory, BOB.master_password)


class Daemon:
    """One daemon process. Building a second on the same enclave is a restart."""

    def __init__(self, chained, tmp_path, enclave):
        manifest, item_uuid = chained
        self.asked: list[str] = []
        answers = right_answers()
        self.service = build_service(manifest, tmp_path, enclave=enclave)
        self.service.password_prompt = lambda email: self.asked.append(email) or answers[email]
        (tmp_path / "unlock-chains.json").write_text(json.dumps({BOB.account_uuid: {"item_uuid": item_uuid}}))

    def __call__(self, cmd, client="cli"):
        return call(self.service, cmd, client=client)


def via(outcome) -> dict[str, str]:
    return {a["email"]: a["via"] for a in outcome["accounts"]}


class TestSealing:
    def test_only_the_typed_account_is_sealed(self, chained, tmp_path):
        enclave = FakeEnclave()
        first = Daemon(chained, tmp_path, enclave)

        first(Command.UNLOCK)

        assert first.asked == [ALICE.email]
        assert set(enclave.kept) == {ALICE.account_uuid}

    def test_status_says_until_when_the_seal_holds(self, chained, tmp_path):
        enclave = FakeEnclave()
        daemon = Daemon(chained, tmp_path, enclave)
        daemon(Command.UNLOCK)

        status = daemon(Command.STATUS)

        assert status["sealed_until"] == pytest.approx(enclave.at + daemon.service.session.policy.hard_ttl_s)


class TestAfterARestart:
    def sealed(self, chained, tmp_path):
        enclave = FakeEnclave()
        Daemon(chained, tmp_path, enclave)(Command.UNLOCK)
        return enclave

    def test_unlocking_asks_for_nothing_and_costs_one_touch_id(self, chained, tmp_path):
        enclave = self.sealed(chained, tmp_path)
        restarted = Daemon(chained, tmp_path, enclave)

        outcome = restarted(Command.UNLOCK)

        assert restarted.asked == []
        assert enclave.opens == 1
        assert restarted.service.biometrics.calls == 0  # the enclave's Touch ID is the proof
        assert via(outcome) == {ALICE.email: "enclave", BOB.email: "chain"}

    def test_the_first_read_unlocks_everything_on_one_touch_id(self, chained, tmp_path):
        """No ⌘U after a reboot: the copy that finds the daemon locked opens it."""
        enclave = self.sealed(chained, tmp_path)
        restarted = Daemon(chained, tmp_path, enclave)

        vaults = restarted(Command.VAULTS, client="raycast")

        assert vaults
        assert restarted.asked == []
        assert enclave.opens == 1
        assert {v["account_uuid"] for v in vaults} == {ALICE.account_uuid, BOB.account_uuid}

    def test_restoring_keeps_the_fifteen_day_anchor(self, chained, tmp_path):
        """Restored on day five of fifteen, the keys still go on day fifteen, not twenty.

        Relative to the policy in force rather than in days: the tests run on the
        default limit, where five days would already be past it."""
        enclave = self.sealed(chained, tmp_path)
        restarted = Daemon(chained, tmp_path, enclave)
        ttl = restarted.service.session.policy.hard_ttl_s
        age = ttl / 3
        enclave.at -= age

        restarted(Command.UNLOCK)

        assert restarted.asked == []
        assert restarted(Command.STATUS)["hard_expires_in"] == pytest.approx(ttl - age, abs=60)


class TestNeverSilent:
    def sealed(self, chained, tmp_path):
        enclave = FakeEnclave()
        Daemon(chained, tmp_path, enclave)(Command.UNLOCK)
        return enclave

    def test_a_refused_touch_id_on_unlock_asks_the_password_and_reseals(self, chained, tmp_path):
        enclave = self.sealed(chained, tmp_path)
        before = enclave.at
        enclave.refuse = True
        restarted = Daemon(chained, tmp_path, enclave)
        time.sleep(0.01)

        restarted(Command.UNLOCK)

        assert restarted.asked == [ALICE.email]
        assert enclave.at > before

    def test_a_refused_touch_id_on_a_read_leaves_it_locked_and_asks_nothing(self, chained, tmp_path):
        enclave = self.sealed(chained, tmp_path)
        enclave.refuse = True
        restarted = Daemon(chained, tmp_path, enclave)

        with pytest.raises(DaemonError) as caught:
            restarted(Command.VAULTS, client="raycast")

        assert caught.value.code == ErrorCode.LOCKED
        assert restarted.asked == []

    def test_a_stale_key_is_replaced_by_the_next_typed_password(self, chained, tmp_path):
        """What happens once the master password is changed in 1Password."""
        enclave = FakeEnclave()
        enclave.seal({ALICE.account_uuid: bytes(32)}, time.time())
        daemon = Daemon(chained, tmp_path, enclave)

        daemon(Command.UNLOCK)

        assert enclave.opens == 1
        assert daemon.asked == [ALICE.email]
        assert enclave.kept[ALICE.account_uuid] != bytes(32)


class TestTheCadenceHolds:
    def test_an_expired_seal_is_destroyed_unopened(self, chained, tmp_path):
        enclave = FakeEnclave()
        daemon = Daemon(chained, tmp_path, enclave)
        enclave.seal({ALICE.account_uuid: bytes(32)}, time.time() - daemon.service.session.policy.hard_ttl_s - 60)

        with pytest.raises(DaemonError):
            daemon(Command.VAULTS, client="raycast")

        assert enclave.opens == 0
        assert enclave.sealed_at() is None

    def test_an_explicit_lock_destroys_the_seal(self, chained, tmp_path):
        enclave = FakeEnclave()
        daemon = Daemon(chained, tmp_path, enclave)
        daemon(Command.UNLOCK)

        daemon(Command.LOCK)

        assert enclave.sealed_at() is None


# -- the real helper, as far as a test can take it without a finger ---------------------

import shutil  # noqa: E402

from onepassword_local_search.macos.enclave import Enclave  # noqa: E402


@pytest.fixture(scope="module")
def enclave(tmp_path_factory):
    root = tmp_path_factory.mktemp("enclave")
    enclave = Enclave(root / "state", root / "run")
    (root / "state").mkdir(mode=0o700)
    if not enclave.available():
        pytest.skip("the helper could not be built here")
    return enclave


@pytest.mark.skipif(shutil.which("swiftc") is None, reason="no Swift compiler")
class TestHelper:
    """Build, create, seal, forget -- everything but `open`, which waits on a finger.

    Opening was measured by hand: a Touch ID prompt, then the secret; see the spike."""

    def test_sealing_needs_no_finger_and_keeps_only_ciphertext(self, enclave):
        key = bytes(range(32))

        enclave.seal({"ACCOUNT": key}, sealed_at=1234.5)

        assert enclave.sealed_at() == 1234.5
        stored = enclave.sealed_path.read_bytes()
        assert key not in stored and key.hex().encode() not in stored
        assert enclave.sealed_path.stat().st_mode & 0o077 == 0
        assert enclave.key_path.stat().st_mode & 0o077 == 0

    def test_the_helper_is_rebuilt_only_when_its_source_changes(self, enclave):
        built = enclave.helper.stat().st_mtime_ns

        assert enclave.available()

        assert enclave.helper.stat().st_mtime_ns == built

    def test_forgetting_destroys_the_seal_and_its_key(self, enclave):
        enclave.seal({"ACCOUNT": bytes(32)}, sealed_at=1.0)

        enclave.forget()

        assert enclave.sealed_at() is None
        assert not enclave.key_path.exists()
