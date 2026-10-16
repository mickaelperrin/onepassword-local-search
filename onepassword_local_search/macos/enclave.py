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

The helper is compiled on first use from `enclave_helper.swift` and recompiled when that
source changes. Without `swiftc`, or without a Secure Enclave, nothing is sealed and the
daemon behaves as it did before: `NoEnclave`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import shutil
import subprocess
import threading
import time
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


class Enclave:
    def __init__(self, state_dir: Path, runtime_dir: Path) -> None:
        self.key_path = state_dir / "enclave-key.blob"
        self.sealed_path = state_dir / "sealed-keys.json"
        self.helper = runtime_dir / "enclave-helper"
        self._stamp = runtime_dir / "enclave-helper.sha256"
        self._lock = threading.Lock()

    # -- the helper ----------------------------------------------------------

    def available(self) -> bool:
        return self._ensure_helper() is not None

    def _ensure_helper(self) -> Path | None:
        with self._lock:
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
