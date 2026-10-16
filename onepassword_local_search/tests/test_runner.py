"""The signed launcher: its C behaviour (compiled for real) and its build logic.

The C tests need `clang` and skip without it. The build tests replace every external
command, so nothing is compiled or signed and no keychain is read.
"""

from __future__ import annotations

import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

RUNNER_SOURCE = Path(__file__).parents[1] / "macos" / "op_local_runner.c"

needs_clang = pytest.mark.skipif(shutil.which("clang") is None, reason="clang is not installed")


# --- The launcher itself (S3) -------------------------------------------------------


def compile_runner(directory: Path, target: str) -> Path:
    binary = directory / "launcher"
    subprocess.run(
        ["clang", "-O2", "-Wall", "-Wextra", f'-DOP_LOCAL_PYTHON="{target}"',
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


@needs_clang
def test_the_launcher_cannot_be_compiled_without_a_target(tmp_path):
    completed = subprocess.run(
        ["clang", str(RUNNER_SOURCE), "-o", str(tmp_path / "launcher")],
        capture_output=True, text=True,
    )

    assert completed.returncode != 0
    assert "OP_LOCAL_PYTHON" in completed.stderr
