#!/usr/bin/env python3
"""Spike T3 -- can a plain Python process raise a Touch ID prompt?

This decides whether the daemon's security model is the one that was designed or
a degraded cousin of it. The model keeps the Master Unlock Key in memory and
re-authorises with biometry alone after ten idle minutes; that is what makes it
equivalent to 1Password's own policy instead of merely faster. Take biometry away
and re-authorisation falls back to retyping the master password every ten
minutes, which is *more* friction than the status quo, not less.

Apple states the calling process must be code-signed, and says nothing dependable
about an unbundled, ad-hoc-signed interpreter with no GUI -- which is exactly what
this is. So it gets measured on this machine and this macOS rather than assumed.

Four routes, cheapest first:

  1. LocalAuthentication, biometrics policy. The direct route.
  2. Keychain as gatekeeper: store a token behind an ACL requiring biometry, then
     read it back. The prompt is raised by `securityd`, NOT by the caller, which
     historically succeeds where route 1 fails from an unbundled process. This is
     also the mechanism that would let the daemon persist the MUK later, should
     that ever be wanted -- so a success here is worth more than a pass/fail.
  3. A signed Swift helper binary. Most work, fewest unknowns. Only written if
     both 1 and 2 fail, so it is not implemented here.
  4. LocalAuthentication, device-owner policy (biometry OR account password).
     Strictly more permissive than 1, and sufficient for the actual requirement,
     which is proving a human is present.

`--probe` runs only the non-prompting capability checks, so the answer to "is
biometry even available" costs nothing. Without it, routes that prompt will
prompt: expect up to three Touch ID dialogs.

RESULT (2026-09-21, Darwin 25.6.0, unbundled pyenv CPython 3.12.13, PyObjC 12.2.2):

  route 1  LocalAuthentication, biometrics     OK, prompts and authenticates
  route 2  Keychain gatekeeper                 FAILS, OSStatus -34018
  route 4  LocalAuthentication, device owner   OK, prompts and authenticates

Route 1 working is what the whole design rested on: re-authorising after ten idle
minutes costs one Touch ID and no master password. No Swift helper is needed, and
the degraded fallback stays theoretical.

Route 2's failure is worth as much as the successes. OSStatus -34018 is
errSecMissingEntitlement: an unbundled, ad-hoc-signed process has no
keychain-access-group entitlement, so it cannot own an ACL-protected keychain
item at all. That closes the door on ever persisting the MUK behind a biometric
ACL -- the option the plan parked behind a disabled `store_muk_in_keychain` flag.
Keeping keys in memory only is therefore no longer a trade-off that was chosen;
it is the only thing reachable from here.

FOLLOW-UP (same day): "could we just bundle and sign it?" was measured rather than
argued, across four configurations on this machine, which carries an Apple
Development certificate (team A48FV2X6HA) and no provisioning profile:

    python, ad-hoc, plain keychain item           OK -- and readable with NO prompt
    python, ad-hoc, biometric ACL                 -34018
    swift, team-signed + bundle id, no entitlement -34018
    swift, team-signed + keychain-access-groups   KILLED at launch (SIGKILL)

So bundling is not the blocker. The biometric keychain needs the
`keychain-access-groups` entitlement; that entitlement needs a provisioning profile
authorising it; and without one the system kills the process outright rather than
degrading. A profile means a paid Apple Developer Program membership -- a free
account issues them, but they expire after seven days.

Worth knowing before anyone spends the $99: a signed helper that merely hands the
MUK back to this Python daemon moves the boundary rather than closing the gap.
Whatever can invoke the helper gets the key after one Touch ID, and an ad-hoc-signed
caller has no stable identity to pin against. Doing it properly means the daemon
itself lives inside the signed bundle, which means signing the interpreter and its
dylibs. That is a project, not a flag.
"""

from __future__ import annotations

import secrets
import sys
import threading

LA_POLICY_BIOMETRICS = 1  # LAPolicyDeviceOwnerAuthenticationWithBiometrics
LA_POLICY_DEVICE_OWNER = 2  # LAPolicyDeviceOwnerAuthentication

KEYCHAIN_SERVICE = "fr.dkod.op-local.probe"
KEYCHAIN_ACCOUNT = "spike"
PROMPT_TIMEOUT_S = 60

PASS = "  ok   "
FAIL = "  FAIL "
INFO = "  --   "


def can_evaluate(policy: int) -> tuple[bool, str]:
    """Non-prompting capability check."""
    try:
        from LocalAuthentication import LAContext
    except ImportError as exc:
        return False, f"PyObjC missing: {exc}"
    context = LAContext.alloc().init()
    ok, error = context.canEvaluatePolicy_error_(policy, None)
    if ok:
        kind = getattr(context, "biometryType", lambda: None)()
        return True, f"available (biometryType={kind})"
    return False, str(error.localizedDescription()) if error else "unavailable"


def evaluate(policy: int, reason: str) -> tuple[bool, str]:
    """Raise the prompt and block until the user answers or the timeout expires."""
    try:
        from LocalAuthentication import LAContext
    except ImportError as exc:
        return False, f"PyObjC missing: {exc}"

    context = LAContext.alloc().init()
    done = threading.Event()
    outcome: dict[str, object] = {}

    def reply(success, error):  # delivered on a private queue
        outcome["success"] = bool(success)
        outcome["error"] = error
        done.set()

    context.evaluatePolicy_localizedReason_reply_(policy, reason, reply)
    if not done.wait(timeout=PROMPT_TIMEOUT_S):
        return False, f"no answer within {PROMPT_TIMEOUT_S}s"
    if outcome.get("success"):
        return True, "authenticated"
    error = outcome.get("error")
    return False, str(error.localizedDescription()) if error else "refused"


def keychain_gatekeeper() -> tuple[bool, str]:
    """Store a random token behind a biometry ACL, then read it back.

    The read is what prompts, and securityd is what prompts -- not this process.
    """
    try:
        import Security as sec
        from Foundation import NSData
    except ImportError as exc:
        return False, f"PyObjC missing: {exc}"

    required = (
        "SecAccessControlCreateWithFlags",
        "kSecAccessControlBiometryCurrentSet",
        "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
    )
    missing = [name for name in required if not hasattr(sec, name)]
    if missing:
        return False, f"symbols unavailable in this PyObjC build: {', '.join(missing)}"

    base = {
        sec.kSecClass: sec.kSecClassGenericPassword,
        sec.kSecAttrService: KEYCHAIN_SERVICE,
        sec.kSecAttrAccount: KEYCHAIN_ACCOUNT,
    }
    sec.SecItemDelete(base)  # clear any leftover from an earlier run

    access, error = sec.SecAccessControlCreateWithFlags(
        None,
        sec.kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        sec.kSecAccessControlBiometryCurrentSet,
        None,
    )
    if access is None:
        return False, f"cannot build the ACL: {error}"

    token = secrets.token_bytes(32)
    status = sec.SecItemAdd(
        {**base, sec.kSecAttrAccessControl: access, sec.kSecValueData: NSData.dataWithBytes_length_(token, len(token))},
        None,
    )
    status = status[0] if isinstance(status, tuple) else status
    if status != 0:
        return False, f"SecItemAdd failed with OSStatus {status}"

    try:
        query = {
            **base,
            sec.kSecReturnData: True,
            sec.kSecUseOperationPrompt: "op-local spike: unlock the probe token",
        }
        status, data = sec.SecItemCopyMatching(query, None)
        if status != 0:
            return False, f"SecItemCopyMatching failed with OSStatus {status}"
        read_back = bytes(data) if data is not None else b""
        if read_back != token:
            return False, "the token read back does not match"
        return True, "prompted and returned the token"
    finally:
        sec.SecItemDelete(base)


def main() -> int:
    probe_only = "--probe" in sys.argv[1:]

    print("Touch ID capability (non-prompting)\n")
    biometrics_ok, biometrics_detail = can_evaluate(LA_POLICY_BIOMETRICS)
    print(f"{PASS if biometrics_ok else FAIL}canEvaluatePolicy(biometrics): {biometrics_detail}")
    owner_ok, owner_detail = can_evaluate(LA_POLICY_DEVICE_OWNER)
    print(f"{PASS if owner_ok else FAIL}canEvaluatePolicy(device owner): {owner_detail}")

    if probe_only:
        print(f"\n{INFO}--probe: stopping before anything prompts")
        return 0 if (biometrics_ok or owner_ok) else 1

    winners = []

    print("\nRoute 1 -- LocalAuthentication, biometrics")
    if biometrics_ok:
        ok, detail = evaluate(LA_POLICY_BIOMETRICS, "unlock the op-local daemon")
        print(f"{PASS if ok else FAIL}{detail}")
        if ok:
            winners.append("localauthentication-biometrics")
    else:
        print(f"{INFO}skipped: policy unavailable")

    print("\nRoute 2 -- Keychain gatekeeper (securityd raises the prompt)")
    ok, detail = keychain_gatekeeper()
    print(f"{PASS if ok else FAIL}{detail}")
    if ok:
        winners.append("keychain-acl")

    print("\nRoute 4 -- LocalAuthentication, device owner (biometry or password)")
    if owner_ok:
        ok, detail = evaluate(LA_POLICY_DEVICE_OWNER, "unlock the op-local daemon")
        print(f"{PASS if ok else FAIL}{detail}")
        if ok:
            winners.append("localauthentication-device-owner")
    else:
        print(f"{INFO}skipped: policy unavailable")

    print()
    if winners:
        print(f"WORKING ROUTES: {', '.join(winners)}")
        print("The designed security model holds. Route 3 (Swift helper) is not needed.")
        return 0
    print("NO ROUTE WORKED.")
    print("Next step is route 3, a signed Swift helper binary, before accepting the")
    print("degraded fallback of retyping the master password at every re-authorisation.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
