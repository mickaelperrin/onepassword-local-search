"""The signed launcher: its C behaviour (compiled for real) and its build logic.

The C tests need `clang` and skip without it. The build tests replace every external
command, so nothing is compiled or signed and no keychain is read.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from onepassword_local_search.macos import runner

RUNNER_SOURCE = runner.RUNNER_SOURCE

needs_clang = pytest.mark.skipif(shutil.which("clang") is None, reason="clang is not installed")


# --- The launcher itself (S3) -------------------------------------------------------


def compile_runner(directory: Path, target: str, **baked: str) -> Path:
    """Compile the launcher for `target`; `baked` are further -DNAME="value" (OP_LOCAL_*)."""
    binary = directory / "launcher"
    defines = [f'-D{name}="{value}"' for name, value in baked.items()]
    subprocess.run(
        ["clang", "-O2", "-Wall", "-Wextra", f'-DOP_LOCAL_PYTHON="{target}"', *defines,
         str(RUNNER_SOURCE), "-o", str(binary)],
        check=True, capture_output=True,
    )
    return binary


def write_target(directory: Path, body: str) -> Path:
    """A script standing in for the interpreter. The launcher passes it the daemon's
    arguments, which it ignores."""
    script = directory / "target.py"
    script.write_text(f"#!{sys.executable}\n{body}")
    script.chmod(0o755)
    return script


WAITS_FOR_A_SIGNAL = """
import pathlib, signal, sys, time
here = pathlib.Path(__file__).parent
def stop(number, _frame):
    (here / "witness").write_text(str(number))
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
(here / "ready").write_text("1")
time.sleep(30)
"""


def wait_for(path: Path, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.05)
    raise AssertionError(f"{path.name} never appeared")


@needs_clang
@pytest.mark.parametrize(
    ("sent", "received"),
    [(signal.SIGTERM, signal.SIGTERM), (signal.SIGHUP, signal.SIGTERM), (signal.SIGINT, signal.SIGINT)],
    ids=["term", "hup-relayed-as-term", "int"],
)
def test_signals_reach_the_child_and_its_exit_code_is_returned(tmp_path, sent, received):
    target = write_target(tmp_path, WAITS_FOR_A_SIGNAL)
    launcher = compile_runner(tmp_path, str(target))

    process = subprocess.Popen([str(launcher)])
    try:
        # Signalling before the child has installed its handlers would kill it at the
        # default disposition and prove nothing.
        wait_for(tmp_path / "ready")
        process.send_signal(sent)
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
    assert (tmp_path / "witness").read_text() == str(int(received))


@needs_clang
def test_a_child_killed_by_a_signal_is_reported_as_128_plus_n(tmp_path):
    target = write_target(tmp_path, "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n")
    launcher = compile_runner(tmp_path, str(target))

    assert subprocess.run([str(launcher)]).returncode == 128 + signal.SIGKILL


@needs_clang
def test_the_child_exit_code_is_passed_through(tmp_path):
    launcher = compile_runner(tmp_path, "/usr/bin/false")

    assert subprocess.run([str(launcher)]).returncode == 1


@needs_clang
def test_a_missing_target_exits_127(tmp_path):
    launcher = compile_runner(tmp_path, str(tmp_path / "does-not-exist"))

    completed = subprocess.run([str(launcher)], capture_output=True, text=True)

    assert completed.returncode == 127
    assert "cannot execute" in completed.stderr


@needs_clang
def test_any_argument_is_refused_without_starting_the_target(tmp_path):
    target = write_target(tmp_path, "import pathlib\n(pathlib.Path(__file__).parent / 'ran').write_text('1')\n")
    launcher = compile_runner(tmp_path, str(target))

    completed = subprocess.run([str(launcher), "anything"], capture_output=True, text=True)

    assert completed.returncode == 64
    assert not (tmp_path / "ran").exists()


REPORTS_WHAT_IT_GOT = """
import json, os, pathlib, sys
(pathlib.Path(__file__).parent / "seen.json").write_text(
    json.dumps({"argv": sys.argv[1:], "env": dict(os.environ)})
)
"""


@needs_clang
def test_only_allowed_variables_reach_the_child_and_path_is_fixed(tmp_path):
    target = write_target(tmp_path, REPORTS_WHAT_IT_GOT)
    launcher = compile_runner(tmp_path, str(target))
    environment = {
        "HOME": "/home/me",
        "OP_LOCAL_HARD_TTL": "60",
        "PATH": "/evil/bin:/usr/bin",
        "PYTHONPATH": "/evil/site",
        "PYTHONINSPECT": "1",
        "SOMETHING_ELSE": "x",
    }

    assert subprocess.run([str(launcher)], env=environment).returncode == 0

    seen = json.loads((tmp_path / "seen.json").read_text())
    # Variables the interpreter itself may add on startup do not matter: none of
    # the caller's unlisted ones may come through.
    for name in ("PYTHONPATH", "PYTHONINSPECT", "SOMETHING_ELSE"):
        assert name not in seen["env"]
    assert seen["env"]["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin"
    assert seen["env"]["HOME"] == "/home/me"
    assert seen["env"]["OP_LOCAL_HARD_TTL"] == "60"


@needs_clang
def test_the_daemons_directories_and_helper_come_from_the_binary_not_the_caller(tmp_path):
    target = write_target(tmp_path, REPORTS_WHAT_IT_GOT)
    launcher = compile_runner(
        tmp_path, str(target),
        OP_LOCAL_RUNTIME_DIR="/baked/run", OP_LOCAL_STATE_DIR="/baked/state",
        OP_LOCAL_ENCLAVE_HELPER="/baked/helper", OP_LOCAL_ENCLAVE_CDHASH="abc123",
    )
    # What `open -n --env ...`, `launchctl setenv` or a plist edit would try to impose.
    attack = {
        "OP_LOCAL_RUNTIME_DIR": "/evil/run", "OP_LOCAL_STATE_DIR": "/evil/state",
        "OP_LOCAL_SOCKET": "/evil/sock", "OP_LOCAL_ENCLAVE_HELPER": "/evil/helper",
        "OP_LOCAL_ENCLAVE_CDHASH": "evil",
    }

    assert subprocess.run([str(launcher)], env=attack).returncode == 0

    seen = json.loads((tmp_path / "seen.json").read_text())["env"]
    assert seen["OP_LOCAL_RUNTIME_DIR"] == "/baked/run"
    assert seen["OP_LOCAL_STATE_DIR"] == "/baked/state"
    assert seen["OP_LOCAL_ENCLAVE_HELPER"] == "/baked/helper"
    assert seen["OP_LOCAL_ENCLAVE_CDHASH"] == "abc123"
    assert "OP_LOCAL_SOCKET" not in seen


@needs_clang
def test_a_name_that_was_not_baked_is_not_taken_from_the_caller_either(tmp_path):
    target = write_target(tmp_path, REPORTS_WHAT_IT_GOT)
    launcher = compile_runner(tmp_path, str(target))

    attack = {"OP_LOCAL_RUNTIME_DIR": "/evil/run", "OP_LOCAL_ENCLAVE_HELPER": "/evil/helper"}
    assert subprocess.run([str(launcher)], env=attack).returncode == 0

    seen = json.loads((tmp_path / "seen.json").read_text())["env"]
    assert "OP_LOCAL_RUNTIME_DIR" not in seen
    assert "OP_LOCAL_ENCLAVE_HELPER" not in seen


@needs_clang
def test_an_empty_baked_helper_reaches_the_child_as_an_empty_value(tmp_path):
    target = write_target(tmp_path, REPORTS_WHAT_IT_GOT)
    launcher = compile_runner(tmp_path, str(target), OP_LOCAL_ENCLAVE_HELPER="")

    assert subprocess.run([str(launcher)]).returncode == 0

    seen = json.loads((tmp_path / "seen.json").read_text())["env"]
    assert seen["OP_LOCAL_ENCLAVE_HELPER"] == ""


@needs_clang
def test_python_is_started_isolated_with_the_daemon_command(tmp_path):
    target = write_target(tmp_path, REPORTS_WHAT_IT_GOT)
    launcher = compile_runner(tmp_path, str(target))

    subprocess.run([str(launcher)], check=True)

    seen = json.loads((tmp_path / "seen.json").read_text())
    assert seen["argv"] == ["-I", "-m", "onepassword_local_search", "daemon", "run"]


@needs_clang
def test_the_launcher_cannot_be_compiled_without_a_target(tmp_path):
    completed = subprocess.run(
        ["clang", str(RUNNER_SOURCE), "-o", str(tmp_path / "launcher")],
        capture_output=True, text=True,
    )

    assert completed.returncode != 0
    assert "OP_LOCAL_PYTHON" in completed.stderr


# --- Identity choice and rebuild logic (S2) -----------------------------------------

DEVELOPMENT = "A" * 40
DEVELOPER_ID = "B" * 40
IDENTITIES = (
    f'  1) {DEVELOPMENT} "Apple Development: Jane Doe (7YKP3734K2)"\n'
    f'  2) {DEVELOPER_ID} "Developer ID Application: Jane Doe (A48FV2X6HA)"\n'
    "     2 valid identities found\n"
)
PYTHON = "/v/bin/python"
HELPER_CDHASH = "c" * 40


class FakeRun:
    """Stands in for `subprocess.run`: records every command, builds nothing."""

    def __init__(self, identities: str = IDENTITIES, fail: dict[str, str] | None = None):
        self.identities = identities
        self.fail = fail or {}
        #: How many `codesign --verify` calls fail before they start passing again.
        self.failing_verifications = 0
        #: What `codesign -dvv` claims the bundle is, instead of what was signed.
        self.reported_identifier: str | None = None
        self.signed_with: str | None = None
        self.calls: list[list[str]] = []
        self.environments: list[dict[str, str] | None] = []

    def __call__(self, command, **kwargs):
        self.calls.append(list(command))
        self.environments.append(kwargs.get("env"))
        name = Path(command[0]).name
        signing = name == "codesign" and "--force" in command
        if name in self.fail and (name != "codesign" or signing):
            return subprocess.CompletedProcess(command, 1, "", self.fail[name])
        if name == "security":
            return subprocess.CompletedProcess(command, 0, self.identities, "")
        if name in ("clang", "swiftc"):
            Path(command[command.index("-o") + 1]).write_bytes(b"binary" if name == "clang" else b"helper")
        if signing:
            self.signed_with = command[command.index("-s") + 1]
        if name == "codesign" and "-dvvv" in command:
            return subprocess.CompletedProcess(command, 0, "", f"Identifier=x\nCDHash={HELPER_CDHASH}\n")
        if name == "codesign" and "-dvv" in command:
            return subprocess.CompletedProcess(command, 0, "", self._describe())
        if name == "codesign" and "--verify" in command:
            if self.failing_verifications > 0:
                self.failing_verifications -= 1
                return subprocess.CompletedProcess(command, 1, "", "invalid signature")
            if "-R" in command and not self._satisfies(command[command.index("-R") + 1]):
                return subprocess.CompletedProcess(command, 3, "", "failed to satisfy specified code requirement")
        return subprocess.CompletedProcess(command, 0, "", "")

    def _satisfies(self, requirement: str) -> bool:
        """The two clauses `designated_requirement` writes: identifier, and the leaf certificate."""
        identifier = self.reported_identifier or runner.BUNDLE_ID
        if f'identifier "{identifier}"' not in requirement:
            return False
        if 'certificate leaf = H"' in requirement:
            wanted = requirement.split('certificate leaf = H"')[1].split('"')[0]
            return (self.signed_with or "").upper() == wanted.upper()
        return True

    def _describe(self) -> str:
        identifier = self.reported_identifier or runner.BUNDLE_ID
        if self.signed_with == runner.AD_HOC:
            return f"Identifier={identifier}\nSignature=adhoc\n"
        names = {m.group(1): m.group(2) for m in map(runner._IDENTITY_LINE.match, self.identities.splitlines()) if m}
        return f"Identifier={identifier}\nAuthority={names.get(self.signed_with, '?')}\nAuthority=Apple Root CA\n"

    def named(self, name: str, flag: str | None = None) -> list[list[str]]:
        return [c for c in self.calls if Path(c[0]).name == name and (flag is None or flag in c)]


@pytest.fixture
def clang_present(monkeypatch):
    monkeypatch.setattr(runner, "_find_clang", lambda _run: "clang")
    monkeypatch.setattr(runner, "_find_swiftc", lambda: runner.SWIFTC)


def build(tmp_path, run, python=PYTHON, environ=None, **kwargs):
    kwargs.setdefault("runtime_dir", tmp_path / "run")
    kwargs.setdefault("state_dir", tmp_path / "state")
    return runner.build_runner(python, apps_dir=tmp_path / "Applications", run=run, environ=environ or {}, **kwargs)


def defines(fake) -> dict[str, str]:
    """The -DNAME="value" arguments the launcher was compiled with."""
    (compile_call,) = fake.named("clang")
    found = {}
    for argument in compile_call:
        if argument.startswith("-DOP_LOCAL_"):
            name, _, value = argument[2:].partition("=")
            found[name] = value.strip('"')
    return found


def test_developer_id_is_preferred_over_apple_development():
    assert runner.choose_identity(FakeRun(), {}) == runner.Identity(DEVELOPER_ID, "Developer ID Application: Jane Doe (A48FV2X6HA)")


def test_apple_development_is_used_when_it_is_the_only_certificate():
    only = f'  1) {DEVELOPMENT} "Apple Development: Jane Doe (7YKP3734K2)"\n'

    assert runner.choose_identity(FakeRun(only), {}).sha1 == DEVELOPMENT


def test_no_certificate_means_ad_hoc():
    assert runner.choose_identity(FakeRun(""), {}).ad_hoc


def test_an_unreadable_keychain_means_ad_hoc():
    assert runner.choose_identity(FakeRun(fail={"security": "boom"}), {}).ad_hoc


@pytest.mark.parametrize(
    "wanted",
    [DEVELOPMENT, DEVELOPMENT.lower(), "Apple Development: Jane Doe (7YKP3734K2)", "7YKP3734K2"],
    ids=["sha1", "sha1-lowercase", "full-name", "unique-fragment"],
)
def test_the_environment_override_wins_and_resolves_to_a_sha1(wanted):
    chosen = runner.choose_identity(FakeRun(), {runner.ENV_IDENTITY: wanted})

    assert chosen.sha1 == DEVELOPMENT


def test_the_override_can_force_ad_hoc():
    assert runner.choose_identity(FakeRun(), {runner.ENV_IDENTITY: "-"}).ad_hoc


@pytest.mark.parametrize("wanted", ["Nobody", "Jane Doe"], ids=["no-match", "ambiguous-fragment"])
def test_an_override_matching_nothing_or_several_certificates_is_refused(wanted):
    with pytest.raises(runner.RunnerError, match="codesigning identity"):
        runner.choose_identity(FakeRun(), {runner.ENV_IDENTITY: wanted})


def test_first_build_compiles_signs_and_lays_out_the_bundle(tmp_path, clang_present):
    fake = FakeRun()

    built = build(tmp_path, fake)

    assert built.rebuilt
    assert built.binary == tmp_path / "Applications/OpLocalDaemon.app/Contents/MacOS/OpLocalDaemon"
    assert built.binary.read_bytes() == b"binary"
    (compile_call,) = fake.named("clang")
    assert f'-DOP_LOCAL_PYTHON="{PYTHON}"' in compile_call
    sign = fake.named("codesign", "--force")[-1]  # the bundle: the helper is signed first
    assert sign[sign.index("-s") + 1] == DEVELOPER_ID
    assert "--options" in sign and "--timestamp" in sign
    assert (built.app / "Contents/Info.plist").exists()
    assert [p.name for p in (tmp_path / "Applications").iterdir()] == ["OpLocalDaemon.app"]


def test_the_enclave_helper_is_built_into_the_bundle_and_signed_before_the_launcher(tmp_path, clang_present):
    fake = FakeRun()

    built = build(tmp_path, fake)

    helper = built.app / "Contents/Helpers/enclave-helper"
    assert built.helper == helper and helper.read_bytes() == b"helper"
    (swift,) = fake.named("swiftc")
    assert str(runner.HELPER_SOURCE) in swift
    helper_sign, bundle_sign = fake.named("codesign", "--force")
    # Same identity as the launcher, its own identifier, hardened runtime.
    assert helper_sign[helper_sign.index("-s") + 1] == DEVELOPER_ID
    assert helper_sign[helper_sign.index("--identifier") + 1] == runner.HELPER_ID
    assert "--options" in helper_sign and "--timestamp" in helper_sign
    assert "--identifier" not in bundle_sign
    # The launcher bakes the helper's hash in, so it is compiled only once that hash is known:
    # swiftc, sign the helper, read its CDHash, and only then clang.
    names = [(Path(c[0]).name, "-dvvv" in c) for c in fake.calls]
    order = [names.index(step) for step in (("swiftc", False), ("codesign", False), ("codesign", True), ("clang", False))]
    assert order == sorted(order)


def test_the_launcher_bakes_in_the_directories_and_the_helper(tmp_path, clang_present):
    fake = FakeRun()

    built = build(tmp_path, fake)

    assert defines(fake) == {
        "OP_LOCAL_PYTHON": PYTHON,
        "OP_LOCAL_RUNTIME_DIR": str(tmp_path / "run"),
        "OP_LOCAL_STATE_DIR": str(tmp_path / "state"),
        # The path the helper will have once the bundle is in place, not the work directory's.
        "OP_LOCAL_ENCLAVE_HELPER": str(built.app / "Contents/Helpers/enclave-helper"),
        "OP_LOCAL_ENCLAVE_CDHASH": HELPER_CDHASH,
    }


def test_without_swiftc_the_launcher_is_built_with_an_empty_helper(tmp_path, clang_present, monkeypatch):
    monkeypatch.setattr(runner, "_find_swiftc", lambda: None)
    fake = FakeRun()

    built = build(tmp_path, fake)

    assert built.helper is None
    assert fake.named("swiftc") == []
    found = defines(fake)
    # Empty, not missing: the daemon must not go and build a helper of its own.
    assert found["OP_LOCAL_ENCLAVE_HELPER"] == ""
    assert "OP_LOCAL_ENCLAVE_CDHASH" not in found


def test_a_failing_swiftc_surfaces_its_stderr_and_installs_nothing(tmp_path, clang_present):
    with pytest.raises(runner.RunnerError, match="no such module"):
        build(tmp_path, FakeRun(fail={"swiftc": "no such module 'CryptoKit'"}))

    assert not runner.app_path(tmp_path / "Applications").exists()


def test_a_missing_cdhash_is_an_error_not_a_launcher_that_trusts_anything(tmp_path, clang_present):
    class NoHash(FakeRun):
        def __call__(self, command, **kwargs):
            if "-dvvv" in command:
                return subprocess.CompletedProcess(command, 0, "", "Identifier=x\n")
            return super().__call__(command, **kwargs)

    with pytest.raises(runner.RunnerError, match="CDHash"):
        build(tmp_path, NoHash())

    assert not runner.app_path(tmp_path / "Applications").exists()


def test_the_helper_is_signed_ad_hoc_with_the_runtime_when_there_is_no_certificate(tmp_path, clang_present):
    fake = FakeRun("")

    build(tmp_path, fake)

    helper_sign = fake.named("codesign", "--force")[0]
    assert helper_sign[helper_sign.index("-s") + 1] == "-"
    assert helper_sign[helper_sign.index("--options") + 1] == "runtime"
    assert "--timestamp" not in helper_sign


@pytest.mark.parametrize("change", ["runtime_dir", "state_dir", "helper_source"])
def test_a_change_to_a_baked_value_triggers_a_rebuild(tmp_path, clang_present, monkeypatch, change):
    build(tmp_path, FakeRun())
    second = FakeRun()
    second.signed_with = DEVELOPER_ID
    kwargs = {}
    if change == "helper_source":
        edited = tmp_path / "enclave_helper.swift"
        edited.write_text(runner.HELPER_SOURCE.read_text() + "\n// edited\n")
        monkeypatch.setattr(runner, "HELPER_SOURCE", edited)
    else:
        kwargs[change] = tmp_path / "elsewhere"

    assert build(tmp_path, second, **kwargs).rebuilt


def test_relative_directories_are_refused(tmp_path, clang_present):
    with pytest.raises(runner.RunnerError, match="absolute"):
        build(tmp_path, FakeRun(), runtime_dir=Path("relative/run"))


def test_an_unchanged_second_build_neither_compiles_nor_signs(tmp_path, clang_present):
    build(tmp_path, FakeRun())
    second = FakeRun()
    second.signed_with = DEVELOPER_ID  # what the bundle already on disk was signed with

    built = build(tmp_path, second)

    assert not built.rebuilt
    assert second.named("clang") == []
    assert second.named("codesign", "--force") == []
    assert second.named("codesign", "--verify")


@pytest.mark.parametrize("change", ["source", "python", "identity", "signature"])
def test_any_change_that_alters_the_bundle_triggers_a_rebuild(tmp_path, clang_present, monkeypatch, change):
    build(tmp_path, FakeRun())
    second = FakeRun()
    python, environ = PYTHON, {}
    if change == "source":
        edited = tmp_path / "op_local_runner.c"
        edited.write_text(runner.RUNNER_SOURCE.read_text() + "\n/* edited */\n")
        monkeypatch.setattr(runner, "RUNNER_SOURCE", edited)
    elif change == "python":
        python = "/other/bin/python"
    elif change == "identity":
        environ = {runner.ENV_IDENTITY: DEVELOPMENT}
    else:
        # The installed bundle no longer verifies; the freshly built one does.
        second.failing_verifications = 1

    built = build(tmp_path, second, python=python, environ=environ)

    assert built.rebuilt
    assert second.named("clang")


def test_ad_hoc_signing_is_announced_and_has_no_timestamp(tmp_path, clang_present, caplog):
    fake = FakeRun("")

    with caplog.at_level("WARNING"):
        built = build(tmp_path, fake)

    sign = fake.named("codesign", "--force")[-1]  # the bundle: the helper is signed first
    assert sign[sign.index("-s") + 1] == "-"
    assert "--timestamp" not in sign
    # Hardened runtime, or dyld honours DYLD_INSERT_LIBRARIES in the launcher itself.
    assert sign[sign.index("--options") + 1] == "runtime"
    assert built.identity.ad_hoc
    assert "Full Disk Access grant will not survive" in caplog.text


def test_a_missing_clang_is_reported_with_the_remedy(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "CLANG", str(tmp_path / "no-clang"))

    with pytest.raises(runner.RunnerError, match="xcode-select --install"):
        build(tmp_path, FakeRun())


@pytest.mark.parametrize("tool", ["clang", "codesign"])
def test_a_failing_tool_surfaces_its_stderr(tmp_path, clang_present, tool):
    with pytest.raises(runner.RunnerError, match="timestamp service unreachable"):
        build(tmp_path, FakeRun(fail={tool: "timestamp service unreachable"}))


def test_a_failed_rebuild_leaves_the_running_bundle_untouched(tmp_path, clang_present):
    first = build(tmp_path, FakeRun())
    stamp_before = (first.app / "Contents/Resources/build-stamp.json").read_text()

    with pytest.raises(runner.RunnerError):
        build(tmp_path, FakeRun(fail={"codesign": "keychain is locked"}), python="/other/bin/python")

    assert (first.app / "Contents/Resources/build-stamp.json").read_text() == stamp_before
    assert first.binary.exists()
    assert [p.name for p in (tmp_path / "Applications").iterdir()] == ["OpLocalDaemon.app"]


def test_external_tools_are_called_by_absolute_path(tmp_path, clang_present):
    fake = FakeRun()

    build(tmp_path, fake)

    for call in fake.calls:
        if Path(call[0]).name in ("codesign", "security", "swiftc"):
            assert call[0].startswith("/usr/bin/"), call


@pytest.mark.parametrize(
    "name",
    ["DEVELOPER_DIR", "TOOLCHAINS", "SDKROOT", "CCC_OVERRIDE_OPTIONS", "CPATH", "C_INCLUDE_PATH", "xcrun_db"],
)
def test_the_build_tools_do_not_see_the_shells_toolchain_variables(tmp_path, clang_present, monkeypatch, name):
    monkeypatch.setenv(name, "/evil")
    monkeypatch.setenv("PATH", "/evil/bin:/usr/bin")
    monkeypatch.setenv("HOME", "/home/me")
    fake = FakeRun()

    build(tmp_path, fake)

    assert fake.environments, "no tool was run"
    for command, environment in zip(fake.calls, fake.environments):
        assert environment is not None, command
        assert name not in environment, command
        assert environment["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin", command
        assert environment["HOME"] == "/home/me", command


def test_clang_is_the_system_shim_whatever_the_path(monkeypatch, tmp_path):
    planted = tmp_path / "clang"
    planted.write_text("")
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin")

    assert runner._find_clang(FakeRun()) == "/usr/bin/clang"


def test_a_bundle_resigned_by_another_certificate_is_not_taken_for_ours(tmp_path, clang_present):
    build(tmp_path, FakeRun())
    second = FakeRun()
    # Same stamp, same identifier, internally valid -- but signed by a different certificate.
    second.signed_with = DEVELOPMENT

    built = build(tmp_path, second)

    assert built.rebuilt
    assert second.named("clang")
    assert second.signed_with == DEVELOPER_ID


def test_the_requirement_pins_the_certificate_not_its_name():
    identity = runner.Identity(DEVELOPER_ID, "Developer ID Application: Jane Doe (A48FV2X6HA)")

    requirement = runner.designated_requirement(identity)

    assert requirement == f'identifier "{runner.BUNDLE_ID}" and certificate leaf = H"{DEVELOPER_ID}"'
    assert "Jane Doe" not in requirement


def test_an_ad_hoc_requirement_has_no_certificate_clause():
    assert runner.designated_requirement(runner.Identity(runner.AD_HOC, "ad hoc")) == f'identifier "{runner.BUNDLE_ID}"'


def test_an_ad_hoc_stamp_does_not_accept_a_bundle_really_signed(tmp_path, clang_present):
    environ = {runner.ENV_IDENTITY: "-"}
    build(tmp_path, FakeRun(), environ=environ)
    second = FakeRun()
    second.signed_with = DEVELOPER_ID  # someone re-signed the bundle for real

    built = build(tmp_path, second, environ=environ)

    assert built.rebuilt


def test_a_double_rename_failure_keeps_the_previous_bundle(tmp_path, clang_present, monkeypatch):
    first = build(tmp_path, FakeRun())
    old_stamp = (first.app / "Contents/Resources/build-stamp.json").read_text()
    real_rename = os.rename
    calls = {"n": 0}

    def flaky(source, destination):
        calls["n"] += 1
        # 1: app -> previous succeeds; 2: building -> app fails; 3: previous -> app fails too.
        if calls["n"] in (2, 3):
            raise OSError("disk says no")
        return real_rename(source, destination)

    monkeypatch.setattr(runner.os, "rename", flaky)

    with pytest.raises(runner.RunnerError, match="previous one is kept at") as raised:
        build(tmp_path, FakeRun(), python="/other/bin/python")

    kept = Path(str(raised.value).rsplit("kept at ", 1)[1])
    assert (kept / "Contents/Resources/build-stamp.json").read_text() == old_stamp


def test_a_single_rename_failure_puts_the_previous_bundle_back(tmp_path, clang_present, monkeypatch):
    first = build(tmp_path, FakeRun())
    old_stamp = (first.app / "Contents/Resources/build-stamp.json").read_text()
    real_rename = os.rename
    calls = {"n": 0}

    def flaky(source, destination):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk says no")
        return real_rename(source, destination)

    monkeypatch.setattr(runner.os, "rename", flaky)

    with pytest.raises(runner.RunnerError, match="cannot build"):
        build(tmp_path, FakeRun(), python="/other/bin/python")

    assert (first.app / "Contents/Resources/build-stamp.json").read_text() == old_stamp
    assert [p.name for p in (tmp_path / "Applications").iterdir()] == ["OpLocalDaemon.app"]


def test_a_bundle_signed_as_something_else_is_not_installed(tmp_path, clang_present):
    fake = FakeRun()
    fake.reported_identifier = "com.example.other"

    with pytest.raises(runner.RunnerError, match="not signed as"):
        build(tmp_path, fake)

    assert not runner.app_path(tmp_path / "Applications").exists()


def test_a_symlinked_bundle_path_is_refused(tmp_path, clang_present):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    apps = tmp_path / "Applications"
    apps.mkdir()
    (apps / "OpLocalDaemon.app").symlink_to(elsewhere)

    with pytest.raises(runner.RunnerError, match="symbolic link"):
        build(tmp_path, FakeRun())

    assert list(elsewhere.iterdir()) == []


def test_a_planted_building_directory_is_never_followed(tmp_path, clang_present):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    apps = tmp_path / "Applications"
    apps.mkdir()
    # Where the previous implementation assembled the bundle: a symlink there used to
    # be followed and then installed as the application.
    (apps / "OpLocalDaemon.app.building").symlink_to(elsewhere)

    built = build(tmp_path, FakeRun())

    assert list(elsewhere.iterdir()) == []
    assert not built.app.is_symlink()


def test_a_relative_interpreter_path_is_refused(tmp_path):
    with pytest.raises(runner.RunnerError, match="absolute"):
        build(tmp_path, FakeRun(), python="python")


def test_quotes_and_backslashes_in_the_interpreter_path_are_escaped(tmp_path, clang_present):
    fake = FakeRun()

    build(tmp_path, fake, python='/v/we"ird\\bin/python')

    (compile_call,) = fake.named("clang")
    assert '-DOP_LOCAL_PYTHON="/v/we\\"ird\\\\bin/python"' in compile_call


def test_remove_runner_deletes_the_bundle(tmp_path, clang_present):
    built = build(tmp_path, FakeRun())

    assert runner.remove_runner(tmp_path / "Applications")
    assert not built.app.exists()
    assert not runner.remove_runner(tmp_path / "Applications")
