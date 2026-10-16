"""Keeping the Master Unlock Keys across a restart, behind Touch ID.

Keys in memory die with the process, so a reboot used to cost every master password.
The keychain was the obvious place to keep them and was measured closed: a biometric
item needs `keychain-access-groups`, which needs a provisioning profile. The Secure
Enclave through CryptoKit is not the keychain -- the key never leaves the enclave, and
what comes back is an opaque blob stored like any file -- and an ad-hoc-signed binary
may use it (`spikes/spike_secure_enclave.swift`). So a small Swift helper does, and this
module drives it.

What is at rest is therefore only ciphertext, plus a handle on a key that cannot leave
the chip and cannot be used without a finger enrolled when it was made. Any process of
this user can read both files and ask the enclave -- which raises a Touch ID prompt the
user can refuse, the same exposure the daemon's own re-authorisation already has. Adding
or removing a fingerprint invalidates the key; the daemon then asks for the password
and seals again.

Where the helper comes from depends on how the daemon was started.

Started by the signed launcher (`macos/runner.py`), it runs a helper that was built and
signed at `daemon install` and sits inside the signed bundle. The launcher tells the daemon
its path and its code-directory hash (`OP_LOCAL_ENCLAVE_HELPER`, `OP_LOCAL_ENCLAVE_CDHASH`,
baked into the launcher, not taken from the environment it was given). The daemon checks
that hash before it runs the helper, and never builds one itself: the helper receives the
unlock keys in clear, and the daemon may hold Full Disk Access, so a helper that anyone of
the user's processes could have replaced would be a way to both. An empty value means
"there is no helper": nothing is sealed.

Started any other way (a terminal, `--no-runner`), there is no signed bundle and no extra
access to protect: the helper is compiled on first use from `enclave_helper.swift` into the
runtime directory and recompiled when that source changes. Without `swiftc`, or without a
Secure Enclave, nothing is sealed and the daemon behaves as it did before: `NoEnclave`.

What the check does not close: between it and the helper starting, a process of the same user
could still swap the file. It is re-checked whenever the file's inode, size or times change
(ctime cannot be set from user space), which narrows that to the instant between the two.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from onepassword_local_search.lib.private_files import UnsafePath, read_private, refuse_link, write_private

log = logging.getLogger("op-local.enclave")

HELPER_SOURCE = Path(__file__).with_name("enclave_helper.swift")
#: How often a pending Touch ID checks that its requester is still there.
ABANDON_POLL_S = 0.05
#: A dialog nobody answers must not wedge the daemon.
OPEN_TIMEOUT_S = 60


class NoEnclave:
    """Nothing kept, nothing opened: the daemon as it was before it could survive a restart."""

    def available(self) -> bool:
        return False

    def sealed_at(self) -> float | None:
        return None

    def seal(self, muks: dict[str, bytes], sealed_at: float) -> None:
        return None

    def open(self, abandoned: threading.Event | None = None) -> dict[str, bytes] | None:
        return None

    def forget(self) -> None:
        return None


ENV_HELPER = "OP_LOCAL_ENCLAVE_HELPER"
ENV_CDHASH = "OP_LOCAL_ENCLAVE_CDHASH"
CODESIGN = "/usr/bin/codesign"
_CDHASH = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class EmbeddedHelper:
    """The helper the signed launcher shipped, and the hash it must have. `path` None: none."""

    path: Path | None
    cdhash: str = ""


def embedded_from_environment(environ: Mapping[str, str] = os.environ) -> EmbeddedHelper | None:
    """None when the daemon was not started by the launcher (the variable is absent)."""
    if ENV_HELPER not in environ:
        return None
    value = environ[ENV_HELPER]
    if not value:
        return EmbeddedHelper(None)
    return EmbeddedHelper(Path(value), environ.get(ENV_CDHASH, ""))


def verify_cdhash(path: Path, cdhash: str) -> bool:
    """Is the code at `path` the one with this code-directory hash? Asks the system, with a
    fixed tool and a fixed environment, never anything the daemon was handed."""
    if not _CDHASH.fullmatch(cdhash):
        return False
    try:
        result = subprocess.run(
            [CODESIGN, "--verify", "--strict", "-R", f'=cdhash H"{cdhash}"', str(path)],
            capture_output=True, timeout=30, check=False, env={"PATH": "/usr/bin:/bin"},
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


_FROM_ENVIRONMENT = object()


class Enclave:
    def __init__(
        self,
        state_dir: Path,
        runtime_dir: Path,
        *,
        embedded: EmbeddedHelper | None | object = _FROM_ENVIRONMENT,
        verify: Callable[[Path, str], bool] = verify_cdhash,
    ) -> None:
        self.key_path = state_dir / "enclave-key.blob"
        self.sealed_path = state_dir / "sealed-keys.json"
        self.helper = runtime_dir / "enclave-helper"
        self._stamp = runtime_dir / "enclave-helper.sha256"
        self._lock = threading.Lock()
        self._embedded = embedded_from_environment() if embedded is _FROM_ENVIRONMENT else embedded
        self._verify = verify
        #: What the embedded helper looked like when it last passed (or failed) the check.
        self._verified: tuple | None = None
        self._refused: tuple | None = None

    # -- the helper ----------------------------------------------------------

    def available(self) -> bool:
        return self._ensure_helper() is not None

    def _embedded_helper(self) -> Path | None:
        embedded = self._embedded
        if embedded.path is None:
            return None
        try:
            info = os.stat(embedded.path)
        except OSError as exc:
            log.warning("the Secure Enclave helper %s is not there: %s", embedded.path, exc)
            return None
        # ctime cannot be set from user space: any change to the file moves it.
        state = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if state == self._verified:
            return embedded.path
        if state == self._refused:
            return None
        if self._verify(embedded.path, embedded.cdhash):
            self._verified, self._refused = state, None
            return embedded.path
        self._verified, self._refused = None, state
        log.warning(
            "refusing the Secure Enclave helper %s: it is not the code this daemon was built "
            "with (CDHash mismatch). Nothing will be sealed; reinstall with `op-local daemon install`.",
            embedded.path,
        )
        return None

    def _ensure_helper(self) -> Path | None:
        with self._lock:
            if self._embedded is not None:
                return self._embedded_helper()
            digest = hashlib.sha256(HELPER_SOURCE.read_bytes()).hexdigest()
            try:
                if self.helper.exists() and self._stamp.read_text().strip() == digest:
                    return self.helper
            except OSError:
                pass
            swiftc = shutil.which("swiftc") or "/usr/bin/swiftc"
            if not Path(swiftc).exists():
                log.info("no swiftc: keys will not survive a restart")
                return None
            self.helper.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            building = self.helper.with_suffix(".building")
            try:
                subprocess.run(
                    [swiftc, "-O", str(HELPER_SOURCE), "-o", str(building)],
                    check=True, capture_output=True, timeout=300,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                log.warning("cannot build the enclave helper: %s", exc)
                return None
            os.replace(building, self.helper)
            self.helper.chmod(0o700)
            self._stamp.write_text(digest)
            return self.helper

    def _run(self, verb: str, payload: bytes = b"") -> bytes | None:
        helper = self._ensure_helper()
        if helper is None:
            return None
        result = subprocess.run(
            [str(helper), verb, str(self.key_path)], input=payload, capture_output=True, timeout=60
        )
        if result.returncode != 0:
            log.warning("enclave %s failed: %s", verb, result.stderr.decode(errors="replace").strip())
            return None
        return result.stdout

    # -- the seal ------------------------------------------------------------

    def sealed_at(self) -> float | None:
        try:
            return float(json.loads(read_private(self.sealed_path))["sealed_at"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def seal(self, muks: dict[str, bytes], sealed_at: float) -> None:
        """Replace the seal with these keys. Needs no finger: only the public half is used."""
        try:
            # The helper writes the key blob by name and would write through a link.
            refuse_link(self.key_path)
        except UnsafePath as error:
            log.warning("nothing sealed: %s", error)
            return
        if not self.key_path.exists() and self._run("create") is None:
            return
        payload = json.dumps({account: base64.b64encode(muk).decode() for account, muk in muks.items()})
        sealed = self._run("seal", payload.encode())
        if sealed is None:
            return
        os.chmod(self.key_path, 0o600, follow_symlinks=False)
        write_private(
            self.sealed_path,
            json.dumps({"sealed_at": sealed_at, "blob": base64.b64encode(sealed).decode()}),
        )

    def open(self, abandoned: threading.Event | None = None) -> dict[str, bytes] | None:
        """One Touch ID. None if refused, abandoned, invalidated, or nothing is sealed."""
        helper = self._ensure_helper()
        try:
            blob = base64.b64decode(json.loads(read_private(self.sealed_path))["blob"])
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if helper is None:
            return None
        process = subprocess.Popen(
            [str(helper), "open", str(self.key_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        process.stdin.write(blob)
        process.stdin.close()
        deadline = time.monotonic() + OPEN_TIMEOUT_S
        while process.poll() is None:
            if (abandoned is not None and abandoned.is_set()) or time.monotonic() > deadline:
                # Ending the helper takes its dialog off the screen with it.
                process.terminate()
                process.wait(5)
                return None
            time.sleep(ABANDON_POLL_S)
        output, errors = process.stdout.read(), process.stderr.read()
        if process.returncode != 0:
            log.info("the seal was not opened: %s", errors.decode(errors="replace").strip())
            return None
        try:
            return {account: base64.b64decode(muk) for account, muk in json.loads(output).items()}
        except (ValueError, AttributeError):
            return None

    def forget(self) -> None:
        """Destroy the seal and the key that made it: nothing sealed before survives."""
        for path in (self.sealed_path, self.key_path):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
