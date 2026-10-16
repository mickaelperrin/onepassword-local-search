"""The signed launcher the login agent starts, built and signed on `daemon install`.

Why a launcher at all. Since macOS 27.0.1 a daemon started by launchd may not read the
1Password database, which sits in another application's Group Container protected by TCC:
SQLite failed with `authorization denied` (`Operation not permitted` on the open). The
remedy is to grant the daemon Full Disk Access, and that needs a stable identity to grant
it to: the venv's ad-hoc signed python3.12 changes fingerprint with every rebuild. So the
agent starts `OpLocalDaemon.app`, a few lines of C (`op_local_runner.c`) signed with a real
identity, which forks the interpreter and stays alive as its parent: TCC holds the
launcher responsible for the child, so the child uses the launcher's grant.

The launcher runs one fixed command, the Python baked in at compile time, takes no
arguments and passes on a filtered environment. A launcher holding Full Disk Access that
ran whatever it was handed would lend that access to any process of the user. The
interpreter and the code it imports remain writable by the user, though: that exposure
is accepted, not solved, here.

Two more things are baked in rather than taken from the environment, for the same reason:
the directories the daemon keeps its files in, and the Secure Enclave helper. The helper
receives the unlock keys in clear, so it is built here, at install time, into
`Contents/Helpers`, signed with the same identity, and its code-directory hash is compiled
into the launcher. The daemon checks that hash before running it (see `enclave.py`) instead
of compiling a helper into a directory anyone of the user's processes can write.

Building follows the same idea as `enclave.py`: compile on demand, rebuild only when
something changed. A bundle is a directory the running agent may be executing from, so it
is assembled in a private temporary directory next to its final place, checked, then
swapped in by renaming; a failed build leaves the bundle in place untouched.

What building cannot close: between the compiler writing the binary and `codesign` reading
it, a process of the same user could swap the file, and the swapped file would be signed.
Nothing in this module can stop that (hashing the file first would leave the same window
open). The control that matters sits outside it: who may use the signing key without a
prompt, which is the keychain's ACL on that key.

Signing identity: `OP_LOCAL_SIGN_IDENTITY` (a name or a SHA-1) if set, otherwise the first
codesigning certificate in the keychain among Developer ID Application, Apple Development
and Apple Distribution, otherwise ad hoc. An ad-hoc launcher's fingerprint changes on every
rebuild, so the Full Disk Access grant would have to be renewed each time: it is announced
as such. Identities are always passed to `codesign` as SHA-1: two valid certificates with
the same name make a name ambiguous.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from onepassword_local_search.daemon import paths

log = logging.getLogger(__name__)

APP_NAME = "OpLocalDaemon"
BUNDLE_ID = "fr.dkod.op-local.daemon"
APPS_DIR = Path.home() / "Applications"
RUNNER_SOURCE = Path(__file__).with_name("op_local_runner.c")
#: The Secure Enclave helper travels inside the signed bundle (see `build_runner`).
HELPER_SOURCE = Path(__file__).with_name("enclave_helper.swift")
HELPER_NAME = "enclave-helper"
HELPER_ID = f"{BUNDLE_ID}.enclave-helper"

ENV_IDENTITY = "OP_LOCAL_SIGN_IDENTITY"
AD_HOC = "-"
#: Best first. A Developer ID certificate is the one whose constraint survives rebuilds
#: across machines; Apple Development works locally.
IDENTITY_PREFERENCE = ("Developer ID Application", "Apple Development", "Apple Distribution")

BUILD_TIMEOUT_S = 300
#: Absolute paths, never a PATH lookup: the shell's PATH includes directories the user
#: (or anything running as the user) can write, and a planted `clang` would produce the
#: binary this module then signs with the user's identity.
CODESIGN = "/usr/bin/codesign"
SECURITY = "/usr/bin/security"
SWIFTC = "/usr/bin/swiftc"
#: The Command Line Tools shim, not the toolchain binary `xcrun --find clang` returns:
#: called directly, that one has no SDK and cannot find <errno.h>.
CLANG = "/usr/bin/clang"
#: What the build tools get to see of the shell that ran `daemon install`. The `/usr/bin`
#: shims honour DEVELOPER_DIR, TOOLCHAINS and SDKROOT, clang honours CCC_OVERRIDE_OPTIONS,
#: CPATH and C_INCLUDE_PATH: any of them can make the binary that is then signed with the
#: user's identity something other than the source in this repository.
TOOL_ENV_KEEP = ("HOME", "TMPDIR", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE")
TOOL_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"

_IDENTITY_LINE = re.compile(r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.+)"\s*$')
_CDHASH_LINE = re.compile(r"^CDHash=([0-9a-f]{40})$", re.MULTILINE)

#: Same shape as `subprocess.run`, injectable so the tests never touch clang or codesign.
Run = Callable[..., "subprocess.CompletedProcess[str]"]


class RunnerError(Exception):
    """The launcher could not be built or signed. Carries the failing command's stderr."""


@dataclass(frozen=True)
class Identity:
    sha1: str
    name: str

    @property
    def ad_hoc(self) -> bool:
        return self.sha1 == AD_HOC


@dataclass(frozen=True)
class BuiltRunner:
    app: Path
    binary: Path
    identity: Identity
    rebuilt: bool
    #: The Secure Enclave helper inside the bundle; None when there was no `swiftc` to build it.
    helper: Path | None = None


def app_path(apps_dir: Path | None = None) -> Path:
    return (apps_dir or APPS_DIR) / f"{APP_NAME}.app"


def helper_path(app: Path) -> Path:
    return app / "Contents/Helpers" / HELPER_NAME


def choose_identity(run: Run = subprocess.run, environ: Mapping[str, str] = os.environ) -> Identity:
    wanted = (environ.get(ENV_IDENTITY) or "").strip()
    if wanted == AD_HOC:
        return Identity(AD_HOC, "ad hoc")

    available = _list_identities(run)
    if wanted:
        for identity in available:
            if wanted.upper() == identity.sha1 or wanted == identity.name:
                return identity
        # A fragment of the name is accepted when it picks exactly one certificate.
        partial = [i for i in available if wanted in i.name]
        if len(partial) == 1:
            return partial[0]
        raise RunnerError(
            f"{ENV_IDENTITY}={wanted!r} matches "
            f"{'no' if not partial else 'several'} codesigning identity in the keychain"
        )

    for prefix in IDENTITY_PREFERENCE:
        for identity in available:
            if identity.name.startswith(prefix):
                return identity
    return Identity(AD_HOC, "ad hoc")


def _list_identities(run: Run) -> list[Identity]:
    try:
        result = run(
            [SECURITY, "find-identity", "-v", "-p", "codesigning"],
            capture_output=True, text=True, timeout=60, check=False, env=tool_environment(),
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    found = []
    for line in result.stdout.splitlines():
        match = _IDENTITY_LINE.match(line)
        if match:
            found.append(Identity(match.group(1).upper(), match.group(2)))
    return found


def info_plist() -> bytes:
    return plistlib.dumps(
        {
            "CFBundleIdentifier": BUNDLE_ID,
            "CFBundleName": APP_NAME,
            "CFBundleDisplayName": "op-local",
            "CFBundleExecutable": APP_NAME,
            "CFBundlePackageType": "APPL",
            "CFBundleInfoDictionaryVersion": "6.0",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1",
            "LSBackgroundOnly": True,
        }
    )


def build_stamp(
    python: str, identity: Identity, runtime_dir: Path, state_dir: Path, with_helper: bool
) -> dict[str, str]:
    """Everything the bundle's content depends on. Sealed inside the bundle, so it cannot
    drift from what was actually built."""
    return {
        "source_sha256": hashlib.sha256(RUNNER_SOURCE.read_bytes()).hexdigest(),
        "helper_source_sha256": hashlib.sha256(HELPER_SOURCE.read_bytes()).hexdigest() if with_helper else "",
        "python": python,
        "runtime_dir": str(runtime_dir),
        "state_dir": str(state_dir),
        "identity_sha1": identity.sha1,
        "info_plist_sha256": hashlib.sha256(info_plist()).hexdigest(),
    }


def designated_requirement(identity: Identity) -> str:
    """What a bundle must satisfy to count as ours: the identifier, and for a real identity
    the very certificate chosen. The SHA-1 `security find-identity` prints is the leaf
    certificate's fingerprint, so this pins the certificate, not a name that two of them can
    share. Ad hoc has no certificate to pin."""
    requirement = f'identifier "{BUNDLE_ID}"'
    if identity.ad_hoc:
        return requirement
    return f'{requirement} and certificate leaf = H"{identity.sha1}"'


def signed_as(run: Run, bundle: Path, identity: Identity) -> bool:
    """True when `bundle` verifies and satisfies `designated_requirement(identity)`.

    A plain `codesign --verify` accepts a bundle re-signed by anyone, ad hoc included, as long as
    it is internally consistent; that is what the requirement is for. An ad-hoc identity has no
    certificate to test, so the signature kind is read instead.
    """
    # --deep: the Secure Enclave helper inside the bundle is nested code and must verify too.
    check = [CODESIGN, "--verify", "--deep", "--strict", "-R", "=" + designated_requirement(identity), str(bundle)]
    if _run(run, check, check=False).returncode != 0:
        return False
    if identity.ad_hoc:
        details = _run(run, [CODESIGN, "-dvv", str(bundle)], check=False).stderr or ""
        return "Signature=adhoc" in details.splitlines()
    return True


def needs_rebuild(app: Path, stamp: dict[str, str], identity: Identity, run: Run = subprocess.run) -> bool:
    try:
        if json.loads(_stamp_file(app).read_text()) != stamp:
            return True
    except (OSError, ValueError):
        return True
    if not (app / "Contents/MacOS" / APP_NAME).exists():
        return True
    return not signed_as(run, app, identity)


def build_runner(
    python: str,
    *,
    apps_dir: Path | None = None,
    run: Run = subprocess.run,
    environ: Mapping[str, str] = os.environ,
    runtime_dir: Path | None = None,
    state_dir: Path | None = None,
) -> BuiltRunner:
    """Make sure `OpLocalDaemon.app` is built for `python` and signed, and say where it is.

    Besides the interpreter, the bundle bakes in where the daemon keeps its files
    (`runtime_dir`, `state_dir`, defaulting to the daemon's own) and carries the Secure
    Enclave helper, signed with the same identity. The launcher is told the helper's path and
    code-directory hash at compile time; the daemon checks the hash before every use, so a
    helper swapped for another program is refused instead of being handed the unlock keys.
    """
    if not os.path.isabs(python):
        raise RunnerError(f"the interpreter must be an absolute path, got {python!r}")
    runtime_dir = Path(runtime_dir) if runtime_dir else paths.runtime_dir()
    state_dir = Path(state_dir) if state_dir else paths.state_dir()
    for directory in (runtime_dir, state_dir):
        if not directory.is_absolute():
            raise RunnerError(f"{directory} must be an absolute path")

    app = app_path(apps_dir)
    binary = app / "Contents/MacOS" / APP_NAME
    identity = choose_identity(run, environ)
    swiftc = _find_swiftc()
    stamp = build_stamp(python, identity, runtime_dir, state_dir, with_helper=swiftc is not None)
    final_helper = helper_path(app) if swiftc else None
    if not needs_rebuild(app, stamp, identity, run):
        return BuiltRunner(app, binary, identity, rebuilt=False, helper=final_helper)

    clang = _find_clang(run)
    if swiftc is None:
        log.warning("no swiftc: the launcher is built without the Secure Enclave helper, "
                    "so the unlock keys will not survive a restart")
    if identity.ad_hoc:
        log.warning(
            "signing the launcher ad hoc: its Full Disk Access grant will not survive a "
            "rebuild; set %s to a codesigning identity",
            ENV_IDENTITY,
        )

    app.parent.mkdir(parents=True, exist_ok=True)
    if app.is_symlink():
        raise RunnerError(f"{app} is a symbolic link; refusing to build over it")
    # A fresh private directory (0700, unpredictable name) next to the destination, so
    # the final rename stays on one filesystem and nothing of the user's can be waiting
    # at a known path to be followed, written into, or signed.
    workdir = Path(tempfile.mkdtemp(prefix=f".{APP_NAME}.", dir=app.parent))
    building = workdir / app.name
    previous = workdir / "previous.app"
    keep_workdir = False
    try:
        (building / "Contents/MacOS").mkdir(parents=True)
        (building / "Contents/Resources").mkdir()
        (building / "Contents/Info.plist").write_bytes(info_plist())
        _stamp_file(building).write_text(json.dumps(stamp, sort_keys=True))

        baked = {
            "OP_LOCAL_PYTHON": python,
            "OP_LOCAL_RUNTIME_DIR": str(runtime_dir),
            "OP_LOCAL_STATE_DIR": str(state_dir),
            # Empty, not absent, when there is no helper: the daemon must not go and build
            # one of its own in a directory anyone can write to.
            "OP_LOCAL_ENCLAVE_HELPER": "",
        }
        if swiftc is not None:
            built_helper = helper_path(building)
            built_helper.parent.mkdir()
            _run(run, [swiftc, "-O", str(HELPER_SOURCE), "-o", str(built_helper)])
            _run(run, _sign_command(identity, built_helper, identifier=HELPER_ID))
            baked["OP_LOCAL_ENCLAVE_HELPER"] = str(final_helper)
            baked["OP_LOCAL_ENCLAVE_CDHASH"] = _cdhash(run, built_helper)

        _run(run, [
            clang, "-O2", "-Wall", "-Wextra",
            *[f'-D{name}="{_c_escape(value)}"' for name, value in baked.items()],
            str(RUNNER_SOURCE), "-o", str(building / "Contents/MacOS" / APP_NAME),
        ])
        _run(run, _sign_command(identity, building))
        _run(run, [CODESIGN, "--verify", "--strict", str(building)])
        if not signed_as(run, building, identity):
            raise RunnerError(f"{building} is not signed as {BUNDLE_ID} by {identity.name}")

        if app.exists():
            os.rename(app, previous)
        try:
            os.rename(building, app)
        except OSError as exc:
            if previous.exists():
                try:
                    os.rename(previous, app)
                except OSError as restore_error:
                    # The working bundle is the one thing not to lose: leave it where it is.
                    keep_workdir = True
                    raise RunnerError(
                        f"could not install the new launcher ({exc}) nor put the previous one back "
                        f"({restore_error}); the previous one is kept at {previous}"
                    ) from restore_error
            raise
    except OSError as exc:
        raise RunnerError(f"cannot build {app}: {exc}") from exc
    finally:
        if not keep_workdir:
            shutil.rmtree(workdir, ignore_errors=True)
    return BuiltRunner(app, binary, identity, rebuilt=True, helper=final_helper)


def _sign_command(identity: Identity, target: Path, identifier: str | None = None) -> list[str]:
    command = [CODESIGN, "--force", "--options", "runtime"]
    # Hardened runtime on an ad-hoc signature too: without it dyld honours
    # DYLD_INSERT_LIBRARIES in the process that carries the grant.
    if not identity.ad_hoc:
        command.append("--timestamp")
    if identifier:
        command += ["--identifier", identifier]
    return command + ["-s", AD_HOC if identity.ad_hoc else identity.sha1, str(target)]


def _cdhash(run: Run, target: Path) -> str:
    details = _run(run, [CODESIGN, "-dvvv", str(target)]).stderr or ""
    found = _CDHASH_LINE.search(details)
    if found is None:
        raise RunnerError(f"codesign did not report a CDHash for {target}")
    return found.group(1)


def remove_runner(apps_dir: Path | None = None) -> bool:
    app = app_path(apps_dir)
    existed = app.exists()
    shutil.rmtree(app, ignore_errors=True)
    return existed


def _stamp_file(app: Path) -> Path:
    return app / "Contents/Resources/build-stamp.json"


def _find_swiftc() -> str | None:
    return SWIFTC if Path(SWIFTC).exists() else None


def _find_clang(_run: Run) -> str:
    if not Path(CLANG).exists():
        raise RunnerError("clang not found: install the Command Line Tools with `xcode-select --install`")
    return CLANG


def _c_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def tool_environment() -> dict[str, str]:
    environment = {name: os.environ[name] for name in TOOL_ENV_KEEP if name in os.environ}
    environment["PATH"] = TOOL_PATH
    return environment


def _run(run: Run, command: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    try:
        result = run(
            command, capture_output=True, text=True, timeout=BUILD_TIMEOUT_S, check=False,
            env=tool_environment(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RunnerError(f"{command[0]} could not run: {exc}") from exc
    if check and result.returncode != 0:
        raise RunnerError(
            f"{command[0]} failed (exit {result.returncode}): {(result.stderr or '').strip()}"
        )
    return result
