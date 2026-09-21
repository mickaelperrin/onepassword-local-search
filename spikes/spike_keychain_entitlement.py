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

The open question this script exists to answer is the next one: a **Developer ID
Application** certificate validates its team prefix straight from the signature and
is expected to carry the entitlement with no profile at all. Create one (Xcode ->
Settings -> Accounts -> Manage Certificates -> + -> Developer ID Application), then
run this. It tries every identity it finds and reports which combination works.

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
            print()

        print("A line reading OK means the Master Unlock Key could be stored behind")
        print("Touch ID with that identity, and the master password stops being typed.")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
