"""Files the daemon owns must not be redirected by a link planted in their place.

Each store is checked against the same attack: a symbolic link (or a hard link) standing
where its file should be, pointing at a victim the planting process could not itself write.
The victim must come out untouched.
"""

from __future__ import annotations

import os
import stat

import pytest

from onepassword_local_search.daemon import paths, server
from onepassword_local_search.daemon.audit import AuditLog
from onepassword_local_search.daemon.peers import PeerRegistry
from onepassword_local_search.lib import private_files as private
from onepassword_local_search.macos.enclave import Enclave
from onepassword_local_search.services.AccountService import write_unlock_chain_entries
from onepassword_local_search.services.MappingStore import MappingStore

VICTIM_TEXT = "do not touch\n"


@pytest.fixture
def victim(tmp_path):
    target = tmp_path / "victim"
    target.write_text(VICTIM_TEXT)
    target.chmod(0o644)
    return target


def link(tmp_path, name, victim, *, hard=False):
    path = tmp_path / name
    (os.link if hard else os.symlink)(victim, path)
    return path


def untouched(victim) -> bool:
    return victim.read_text() == VICTIM_TEXT and stat.S_IMODE(victim.stat().st_mode) == 0o644


# --- the helpers ---------------------------------------------------------------------


def test_a_private_directory_is_created_0700(tmp_path):
    private.ensure_private_dir(tmp_path / "a/b")

    assert stat.S_IMODE((tmp_path / "a/b").stat().st_mode) == 0o700


def test_a_loose_existing_directory_is_tightened(tmp_path):
    loose = tmp_path / "loose"
    loose.mkdir(mode=0o755)

    private.ensure_private_dir(loose)

    assert stat.S_IMODE(loose.stat().st_mode) == 0o700


@pytest.mark.parametrize("dangling", [False, True], ids=["to-a-directory", "dangling"])
def test_a_directory_that_is_a_link_is_refused(tmp_path, dangling):
    real = tmp_path / "real"
    if not dangling:
        real.mkdir(mode=0o755)
    (tmp_path / "state").symlink_to(real)

    with pytest.raises(private.UnsafePath):
        private.ensure_private_dir(tmp_path / "state")

    if not dangling:
        assert stat.S_IMODE(real.stat().st_mode) == 0o755  # the target was not tightened


def test_open_private_refuses_a_symbolic_link_and_leaves_the_target_alone(tmp_path, victim):
    with pytest.raises(private.UnsafePath, match="symbolic link"):
        private.open_private(link(tmp_path, "f", victim), os.O_WRONLY | os.O_TRUNC)

    assert untouched(victim)


def test_open_private_refuses_a_hard_link(tmp_path, victim):
    with pytest.raises(private.UnsafePath, match="hard link"):
        private.open_private(link(tmp_path, "f", victim, hard=True), os.O_WRONLY)

    assert victim.read_text() == VICTIM_TEXT


def test_open_private_refuses_a_directory(tmp_path):
    (tmp_path / "d").mkdir()

    with pytest.raises(OSError):
        private.open_private(tmp_path / "d", os.O_RDONLY)


def test_open_private_sets_the_mode_on_an_existing_file(tmp_path):
    path = tmp_path / "f"
    path.write_text("x")
    path.chmod(0o644)

    os.close(private.open_private(path, os.O_RDONLY))

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_write_private_replaces_a_link_instead_of_following_it(tmp_path, victim):
    path = link(tmp_path, "f", victim)

    private.write_private(path, "mine")

    assert untouched(victim)
    assert not path.is_symlink() and path.read_text() == "mine"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_write_private_leaves_no_temporary_file_behind(tmp_path):
    private.write_private(tmp_path / "f", "x")

    assert [p.name for p in tmp_path.iterdir()] == ["f"]


def test_append_private_appends_and_creates_0600(tmp_path):
    private.append_private(tmp_path / "log", "a\n")
    private.append_private(tmp_path / "log", "b\n")

    assert (tmp_path / "log").read_text() == "a\nb\n"
    assert stat.S_IMODE((tmp_path / "log").stat().st_mode) == 0o600


def test_read_private_refuses_a_link(tmp_path, victim):
    with pytest.raises(private.UnsafePath):
        private.read_private(link(tmp_path, "f", victim))


def test_refuse_link_accepts_a_missing_or_plain_file(tmp_path):
    private.refuse_link(tmp_path / "missing")
    (tmp_path / "plain").write_text("x")
    private.refuse_link(tmp_path / "plain")


# --- each store ------------------------------------------------------------------------


def test_the_audit_log_does_not_write_through_a_link(tmp_path, victim):
    log = AuditLog(link(tmp_path, "audit.log", victim))

    log.record(client="x", action="read", item_uuid="u")  # must not raise: an audit line is never fatal

    assert untouched(victim)
    assert log.tail() == []


def test_the_audit_log_rotation_does_not_truncate_through_a_link(tmp_path, victim, monkeypatch):
    real = tmp_path / "real.log"
    log = AuditLog(real)
    monkeypatch.setattr("onepassword_local_search.daemon.audit.MAX_LINES", 2)
    for index in range(4):
        log.record(client="x", action="read", item_uuid=str(index))

    assert len(real.read_text().splitlines()) == 2
    assert stat.S_IMODE(real.stat().st_mode) == 0o600


def test_the_peer_registry_does_not_write_through_a_link(tmp_path, victim):
    registry = PeerRegistry(link(tmp_path, "clients.json", victim))

    registry.enroll("raycast")

    assert untouched(victim)
    assert registry.identify("nothing") is None


def test_the_unlock_chain_file_does_not_write_through_a_link(tmp_path, victim):
    write_unlock_chain_entries(link(tmp_path, "chains.json", victim), {"a": {"item_uuid": "u"}})

    assert untouched(victim)


def test_the_mapping_store_refuses_a_link(tmp_path, victim):
    store = MappingStore(link(tmp_path, "mapping.sqlite", victim))

    with pytest.raises(private.UnsafePath):
        store._connect()

    assert untouched(victim)


def test_the_instance_lock_refuses_a_link(tmp_path, victim, monkeypatch):
    monkeypatch.setenv("OP_LOCAL_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("OP_LOCAL_STATE_DIR", str(tmp_path / "state"))
    paths.ensure_dirs()
    paths.lock_path().symlink_to(victim)

    with pytest.raises(private.UnsafePath):
        server._acquire_single_instance_lock()

    assert untouched(victim)


def test_the_cli_token_is_not_written_through_a_link(tmp_path, victim, monkeypatch):
    monkeypatch.setenv("OP_LOCAL_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("OP_LOCAL_STATE_DIR", str(tmp_path / "state"))
    paths.ensure_dirs()
    (paths.runtime_dir() / "cli.token").symlink_to(victim)

    token = server.ensure_cli_token()

    assert untouched(victim)
    assert (paths.runtime_dir() / "cli.token").read_text() == token


def test_ensure_dirs_refuses_a_state_directory_that_is_a_link(tmp_path, monkeypatch):
    real = tmp_path / "elsewhere"
    real.mkdir(mode=0o755)
    (tmp_path / "state").symlink_to(real)
    monkeypatch.setenv("OP_LOCAL_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("OP_LOCAL_STATE_DIR", str(tmp_path / "state"))

    with pytest.raises(private.UnsafePath):
        paths.ensure_dirs()

    assert stat.S_IMODE(real.stat().st_mode) == 0o755


def test_the_enclave_seal_is_not_written_through_a_link(tmp_path, victim):
    enclave = Enclave(tmp_path / "state", tmp_path / "run")
    (tmp_path / "state").mkdir()
    enclave.sealed_path.symlink_to(victim)
    enclave.key_path.write_text("blob")
    enclave._run = lambda verb, payload=b"": b"sealed"  # the helper is not what is tested

    enclave.seal({"acct": b"key"}, 1.0)

    assert untouched(victim)
    assert enclave.sealed_at() == 1.0


def test_the_enclave_does_not_create_its_key_through_a_link(tmp_path, victim):
    enclave = Enclave(tmp_path / "state", tmp_path / "run")
    (tmp_path / "state").mkdir()
    enclave.key_path.symlink_to(tmp_path / "does-not-exist")
    calls: list[str] = []
    enclave._run = lambda verb, payload=b"": calls.append(verb) or b"x"

    enclave.seal({"acct": b"key"}, 1.0)

    assert "create" not in calls
    assert not (tmp_path / "does-not-exist").exists()
