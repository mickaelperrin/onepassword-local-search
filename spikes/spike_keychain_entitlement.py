#!/usr/bin/env python3
"""Spike: can a signed binary own a keychain item protected by Touch ID?

Deciding this settles whether the Master Unlock Key can ever be stored at rest, and
therefore whether the master password can stop being typed at all -- which is what
1Password itself does for its own Touch ID unlock.

Measured on 2026-09-21 with an *Apple Development* certificate and no provisioning
profile:

    python, ad-hoc, plain item                     OK -- readable with NO prompt
    python, ad-hoc, biometric ACL                  -34018 errSecMissingEntitlement
    swift, team-signed + bundle id, no entitlement  -34018
    swift, team-signed + keychain-access-groups     KILLED at launch (SIGKILL)

The kill is the informative one: the system refuses the entitlement outright rather
than degrading, because an Apple Development identity needs a provisioning profile
authorising it and there was none.

A Developer ID Application certificate was then created and measured too. It fails
identically -- and so does a real `.app` bundle signed with it. Cumulatively:

    certificate type   Apple Development and Developer ID    both killed
    packaging          bare Mach-O and real .app bundle      both killed
    without the entitlement                                  -34018, runs fine

Eliminating the certificate and the packaging leaves one authorising mechanism:
an embedded **provisioning profile**. On macOS `keychain-access-groups` is a
restricted entitlement whose access group has to be validated against a registered
App ID, and the profile is what carries that validation. So the remaining path is:
register the App ID, create a Developer ID provisioning profile for it, drop it at
`Contents/embedded.provisionprofile`, then sign. All of it needs the paid
membership, and none of it is a code change.

This script tries every identity in the keychain, bare and bundled, and reports
which combination works. A line reading OK is the answer.

Nothing is left behind: every probe item is deleted, and the build goes to a
temporary directory.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SERVICE = "fr.dkod.op-local.entitlement-probe"

PROBE_SWIFT = """
import Foundation
import Security

let service = "%SERVICE%"
let group = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : ""

var base: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecAttrAccount as String: "probe",
    kSecUseDataProtectionKeychain as String: true,
]
if !group.isEmpty { base[kSecAttrAccessGroup as String] = group }
SecItemDelete(base as CFDictionary)

var error: Unmanaged<CFError>?
guard let access = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, &error
) else { print("ACL_FAILED"); exit(2) }

var add = base
add[kSecAttrAccessControl as String] = access
add[kSecValueData as String] = "probe".data(using: .utf8)!

let status = SecItemAdd(add as CFDictionary, nil)
if status == errSecSuccess {
    print("OK")
    SecItemDelete(base as CFDictionary)
} else {
    print("FAILED \\(status)")
}
"""

INFO_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>fr.dkod.op-local.probe</string>
  <key>CFBundleName</key><string>op-local probe</string>
  <key>CFBundleVersion</key><string>1.0</string>
</dict></plist>
"""

ENTITLEMENTS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>keychain-access-groups</key>
  <array><string>%GROUP%</string></array>
</dict></plist>
"""


def identities() -> list[tuple[str, str]]:
    """(hash, description) for every code-signing identity in the keychain."""
    out = subprocess.run(
        ["security", "find-identity", "-v", "-p", "codesigning"],
        capture_output=True,
        text=True,
    ).stdout
    return re.findall(r"([0-9A-F]{40})\s+\"([^\"]+)\"", out)


def team_of(binary: Path) -> str | None:
    out = subprocess.run(
        ["codesign", "-dv", str(binary)], capture_output=True, text=True
    ).stderr
    match = re.search(r"TeamIdentifier=(\S+)", out)
    return None if not match or match.group(1) == "not" else match.group(1)


def run_probe(binary: Path, group: str = "") -> str:
    result = subprocess.run(
        [str(binary), group], capture_output=True, text=True, timeout=30
    )
    if result.returncode < 0:
        return f"KILLED by signal {-result.returncode} (entitlement refused outright)"
    return (result.stdout or result.stderr).strip() or f"exit {result.returncode}"


def _make_bundle(workdir: Path, binary: Path) -> Path:
    """Wrap the probe in a minimal .app, to rule packaging in or out."""
    bundle = workdir / "Probe.app"
    macos = bundle / "Contents" / "MacOS"
    macos.mkdir(parents=True, exist_ok=True)
    shutil.copy2(binary, macos / "probe")
    (bundle / "Contents" / "Info.plist").write_text(
        INFO_PLIST.replace("fr.dkod.op-local.probe", "fr.dkod.op-local.probe").replace(
            "</dict>",
            "  <key>CFBundleExecutable</key><string>probe</string>\n"
            "  <key>CFBundlePackageType</key><string>APPL</string>\n</dict>",
        )
    )
    return bundle


def main() -> int:
    if not shutil.which("swiftc"):
        print("swiftc is required (install the Xcode command line tools)", file=sys.stderr)
        return 2

    found = identities()
    if not found:
        print("no code-signing identity in the keychain", file=sys.stderr)
        return 2

    print("identities available:")
    for _, description in found:
        print(f"  {description}")
    print()

    workdir = Path(tempfile.mkdtemp(prefix="opl-entitlement-"))
    try:
        source = workdir / "probe.swift"
        source.write_text(PROBE_SWIFT.replace("%SERVICE%", SERVICE))
        (workdir / "Info.plist").write_text(INFO_PLIST)
        binary = workdir / "probe"

        subprocess.run(
            ["swiftc", "-O", str(source), "-o", str(binary),
             "-Xlinker", "-sectcreate", "-Xlinker", "__TEXT",
             "-Xlinker", "__info_plist", "-Xlinker", str(workdir / "Info.plist")],
            check=True, capture_output=True,
        )

        for digest, description in found:
            print(f"--- {description}")
            subprocess.run(
                ["codesign", "--force", "--sign", digest, "--options", "runtime", str(binary)],
                check=False, capture_output=True,
            )
            team = team_of(binary)
            print(f"    team={team}")
            print(f"    default access group, no entitlement : {run_probe(binary)}")

            if not team:
                print("    (no team id: cannot form a valid access group)")
                continue
            group = f"{team}.fr.dkod.op-local"
            (workdir / "ent.plist").write_text(ENTITLEMENTS.replace("%GROUP%", group))
            subprocess.run(
                ["codesign", "--force", "--sign", digest, "--entitlements",
                 str(workdir / "ent.plist"), "--options", "runtime", str(binary)],
                check=False, capture_output=True,
            )
            print(f"    keychain-access-groups={group} : {run_probe(binary, group)}")

            # A real bundle, in case entitlement validation needs one. It does not:
            # measured, this is killed exactly like the bare binary.
            bundled = _make_bundle(workdir, binary)
            (workdir / "ent.plist").write_text(
                ENTITLEMENTS.replace("%GROUP%", f"{team}.fr.dkod.op-local.probe")
            )
            subprocess.run(
                ["codesign", "--force", "--deep", "--sign", digest, "--entitlements",
                 str(workdir / "ent.plist"), "--options", "runtime", str(bundled)],
                check=False, capture_output=True,
            )
            executable = bundled / "Contents" / "MacOS" / "probe"
            verdict = run_probe(executable, f"{team}.fr.dkod.op-local.probe")
            print(f"    same, inside a real .app bundle : {verdict}")
            profile = bundled / "Contents" / "embedded.provisionprofile"
            print(f"    embedded provisioning profile : {'present' if profile.exists() else 'ABSENT'}")
            print()

        print("A line reading OK means the Master Unlock Key could be stored behind")
        print("Touch ID with that identity, and the master password stops being typed.")
        print()
        print("All KILLED and no OK means the entitlement is still unauthorised. The")
        print("remaining step is an embedded provisioning profile for a registered App")
        print("ID -- a portal exercise, not a code change.")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
