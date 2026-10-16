"""The Secure Enclave helper shipped inside the signed bundle.

The daemon may hold Full Disk Access and hands this helper the unlock keys in clear, so when
the launcher says "the helper is this file, with this hash" the daemon must check the hash
before every use, and must never build a helper of its own in its place.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from onepassword_local_search.macos import enclave as enclave_module
from onepassword_local_search.macos.enclave import (
    Enclave,
    EmbeddedHelper,
    embedded_from_environment,
    verify_cdhash,
)

CDHASH = "a" * 40


class Verdict:
    """A stand-in for the signature check: records what it was asked, answers as told."""

    def __init__(self, ok: bool = True) -> None:
        self.ok = ok
        self.asked: list[tuple[Path, str]] = []

    def __call__(self, path: Path, cdhash: str) -> bool:
        self.asked.append((path, cdhash))
        return self.ok


@pytest.fixture
def helper(tmp_path) -> Path:
    """A helper that behaves like the real one for create/seal, as a script."""
    script = tmp_path / "bundle" / "enclave-helper"
    script.parent.mkdir()
    script.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "verb, blob = sys.argv[1], sys.argv[2]\n"
        "if verb == 'create':\n"
        "    open(blob, 'wb').write(b'blob'); print('created')\n"
        "elif verb == 'seal':\n"
        "    sys.stdout.buffer.write(b'sealed:' + sys.stdin.buffer.read())\n"
        "else:\n"
        "    sys.exit(1)\n"
    )
    script.chmod(0o755)
    return script


@pytest.fixture
def no_other_program(monkeypatch):
    """Anything that tries to compile or run a helper of the daemon's own fails the test."""
    def refuse(*args, **kwargs):
        raise AssertionError(f"unexpected subprocess: {args[0] if args else kwargs}")

    monkeypatch.setattr(enclave_module.subprocess, "run", refuse)
    monkeypatch.setattr(enclave_module.subprocess, "Popen", refuse)


def make(tmp_path, embedded, verdict=None):
    (tmp_path / "state").mkdir(exist_ok=True)
    return Enclave(tmp_path / "state", tmp_path / "run", embedded=embedded, verify=verdict or Verdict())


# --- reading the launcher's word ------------------------------------------------------------


def test_without_the_variable_the_daemon_was_not_started_by_the_launcher():
    assert embedded_from_environment({}) is None


def test_an_empty_variable_means_there_is_no_helper():
    assert embedded_from_environment({"OP_LOCAL_ENCLAVE_HELPER": ""}) == EmbeddedHelper(None)


def test_the_variables_give_the_path_and_the_hash():
    found = embedded_from_environment({"OP_LOCAL_ENCLAVE_HELPER": "/b/h", "OP_LOCAL_ENCLAVE_CDHASH": CDHASH})

    assert found == EmbeddedHelper(Path("/b/h"), CDHASH)


def test_the_environment_is_read_when_nothing_is_given(tmp_path, monkeypatch):
    monkeypatch.setenv("OP_LOCAL_ENCLAVE_HELPER", "/b/h")
    monkeypatch.setenv("OP_LOCAL_ENCLAVE_CDHASH", CDHASH)

    assert Enclave(tmp_path, tmp_path)._embedded == EmbeddedHelper(Path("/b/h"), CDHASH)


# --- using it only when it is the one that was shipped -----------------------------------


def test_a_helper_with_the_right_hash_is_used(tmp_path, helper, no_other_program):
    verdict = Verdict(ok=True)
    enclave = make(tmp_path, EmbeddedHelper(helper, CDHASH), verdict)

    assert enclave.available()
    assert verdict.asked == [(helper, CDHASH)]


def test_a_helper_with_another_hash_is_refused_and_nothing_else_is_tried(tmp_path, helper, no_other_program):
    enclave = make(tmp_path, EmbeddedHelper(helper, CDHASH), Verdict(ok=False))

    assert not enclave.available()
    enclave.seal({"acct": b"key"}, 1.0)  # must neither run the helper nor build one
    assert enclave.open() is None
    assert not (tmp_path / "state" / "sealed-keys.json").exists()
    assert not (tmp_path / "run").exists()  # no helper was compiled in a directory anyone can write


def test_no_helper_means_nothing_is_sealed_and_none_is_built(tmp_path, no_other_program):
    enclave = make(tmp_path, EmbeddedHelper(None))

    assert not enclave.available()
    enclave.seal({"acct": b"key"}, 1.0)
    assert not (tmp_path / "state" / "sealed-keys.json").exists()


def test_a_helper_that_is_gone_is_refused(tmp_path, no_other_program):
    enclave = make(tmp_path, EmbeddedHelper(tmp_path / "missing", CDHASH))

    assert not enclave.available()


def test_a_missing_hash_is_refused_by_the_real_check_without_asking_codesign(tmp_path, helper, no_other_program):
    assert not verify_cdhash(helper, "")
    assert not verify_cdhash(helper, "not-a-hash")


def test_the_check_asks_the_system_tool_for_that_exact_hash(tmp_path, helper, monkeypatch):
    seen = {}

    def fake_run(command, **kwargs):
        seen.update(command=command, env=kwargs.get("env"))
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(enclave_module.subprocess, "run", fake_run)
    monkeypatch.setenv("PYTHONPATH", "/evil")

    assert verify_cdhash(helper, CDHASH)

    assert seen["command"][0] == "/usr/bin/codesign"
    assert seen["command"][-3:-1] == ["-R", f'=cdhash H"{CDHASH}"']
    assert seen["env"] == {"PATH": "/usr/bin:/bin"}


@pytest.mark.parametrize("returncode", [1, 3])
def test_a_failing_check_is_a_refusal(tmp_path, helper, monkeypatch, returncode):
    monkeypatch.setattr(
        enclave_module.subprocess, "run",
        lambda command, **kw: subprocess.CompletedProcess(command, returncode, b"", b"no"),
    )

    assert not verify_cdhash(helper, CDHASH)


def test_a_check_that_cannot_run_is_a_refusal(tmp_path, helper, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("no codesign")

    monkeypatch.setattr(enclave_module.subprocess, "run", broken)

    assert not verify_cdhash(helper, CDHASH)


# --- when it is checked ---------------------------------------------------------------------


def test_an_unchanged_helper_is_checked_once(tmp_path, helper):
    verdict = Verdict()
    enclave = make(tmp_path, EmbeddedHelper(helper, CDHASH), verdict)

    for _ in range(5):
        assert enclave.available()

    assert len(verdict.asked) == 1


def test_a_helper_modified_in_place_is_checked_again_and_refused(tmp_path, helper):
    verdict = Verdict(ok=True)
    enclave = make(tmp_path, EmbeddedHelper(helper, CDHASH), verdict)
    assert enclave.available()

    time.sleep(0.02)
    helper.write_text(helper.read_text() + "\n# tampered\n")
    verdict.ok = False

    assert not enclave.available()
    assert len(verdict.asked) == 2


def test_a_helper_replaced_by_another_file_is_checked_again(tmp_path, helper):
    verdict = Verdict(ok=True)
    enclave = make(tmp_path, EmbeddedHelper(helper, CDHASH), verdict)
    assert enclave.available()

    replacement = helper.with_name("other")
    replacement.write_bytes(helper.read_bytes())
    os.replace(replacement, helper)  # same content, new inode
    verdict.ok = False

    assert not enclave.available()


def test_a_refused_helper_is_not_asked_about_again_while_it_stays_the_same(tmp_path, helper, caplog):
    verdict = Verdict(ok=False)
    enclave = make(tmp_path, EmbeddedHelper(helper, CDHASH), verdict)

    with caplog.at_level("WARNING"):
        for _ in range(4):
            assert not enclave.available()

    assert len(verdict.asked) == 1
    assert caplog.text.count("refusing the Secure Enclave helper") == 1


# --- and it is really the one that runs -----------------------------------------------------


def test_the_verified_helper_is_the_one_that_seals(tmp_path, helper):
    enclave = make(tmp_path, EmbeddedHelper(helper, CDHASH))

    enclave.seal({"acct": b"key"}, 7.0)

    assert (tmp_path / "state" / "enclave-key.blob").read_bytes() == b"blob"
    assert enclave.sealed_at() == 7.0
    assert stat.S_IMODE((tmp_path / "state" / "sealed-keys.json").stat().st_mode) == 0o600
    # Nothing was compiled or left in the runtime directory.
    assert not (tmp_path / "run" / "enclave-helper").exists()
