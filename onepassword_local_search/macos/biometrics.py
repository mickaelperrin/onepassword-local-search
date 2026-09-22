"""Proving a human is present, without asking for the master password again.

This is what makes re-authorisation cost a second instead of a retyped password,
and therefore what makes a ten-minute window tolerable. The spike measured three
routes on this machine (Darwin 25.6.0, unbundled pyenv CPython, PyObjC 12.2.2):

    LocalAuthentication, biometrics policy      works, prompts, authenticates
    Keychain ACL as gatekeeper                  fails, OSStatus -34018
    LocalAuthentication, device-owner policy    works

The keychain failure is `errSecMissingEntitlement`: an unbundled, ad-hoc-signed
process holds no keychain-access-group, so it cannot own an ACL-protected item at
all. That closes the door on ever persisting the Master Unlock Key behind a
biometric ACL -- keeping keys in memory only is not a preference here, it is the
only thing reachable.

Strategies are tried in order and the winner is remembered. The last one always
succeeds at being available and always fails to prove anything, which is what
lets the daemon run degraded on a machine without PyObjC rather than not at all.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

#: LAPolicyDeviceOwnerAuthenticationWithBiometrics
POLICY_BIOMETRICS = 1
#: LAPolicyDeviceOwnerAuthentication -- biometry or the account password.
POLICY_DEVICE_OWNER = 2

#: A dialog left open must not wedge the daemon.
PROMPT_TIMEOUT_S = 60

#: How often a waiting prompt looks at whether its requester is still there. Short
#: enough that a departed client frees the daemon at once, long enough to cost nothing.
ABANDON_POLL_S = 0.05

#: What a prompt answers when nobody is left to receive the answer.
CLIENT_LEFT = "the client left before answering"


@dataclass
class Verdict:
    ok: bool
    strategy: str
    detail: str = ""


class Strategy:
    name = "abstract"

    def available(self) -> bool:
        raise NotImplementedError

    def authenticate(self, reason: str, abandoned: threading.Event | None = None) -> Verdict:
        """Prove presence, or stop as soon as `abandoned` is set.

        `abandoned` is set when the client that asked has hung up. A prompt answered
        for nobody is a prompt the user sat through for nothing -- and, while it is
        open, one that every other request queues behind.
        """
        raise NotImplementedError


class LocalAuthenticationStrategy(Strategy):
    def __init__(self, policy: int, name: str) -> None:
        self.policy = policy
        self.name = name

    def available(self) -> bool:
        try:
            from LocalAuthentication import LAContext
        except ImportError:
            return False
        context = LAContext.alloc().init()
        ok, _ = context.canEvaluatePolicy_error_(self.policy, None)
        return bool(ok)

    def authenticate(self, reason: str, abandoned: threading.Event | None = None) -> Verdict:
        try:
            from LocalAuthentication import LAContext
        except ImportError as exc:
            return Verdict(False, self.name, f"PyObjC unavailable: {exc}")

        context = LAContext.alloc().init()
        done = threading.Event()
        outcome: dict = {}

        def reply(success, error):
            # Delivered on a private queue, hence the Event rather than a return.
            outcome["success"] = bool(success)
            outcome["error"] = error
            done.set()

        context.evaluatePolicy_localizedReason_reply_(self.policy, reason, reply)
        deadline = threading.Event()
        timer = threading.Timer(PROMPT_TIMEOUT_S, deadline.set)
        timer.daemon = True
        timer.start()
        try:
            while not done.wait(timeout=ABANDON_POLL_S):
                if abandoned is not None and abandoned.is_set():
                    # `invalidate` is what takes the dialog off the screen. Merely
                    # returning would leave it there, waiting on a finger for an
                    # answer nobody is waiting for any more.
                    context.invalidate()
                    return Verdict(False, self.name, CLIENT_LEFT)
                if deadline.is_set():
                    context.invalidate()
                    return Verdict(False, self.name, f"no answer within {PROMPT_TIMEOUT_S}s")
        finally:
            timer.cancel()
        if outcome.get("success"):
            return Verdict(True, self.name)
        error = outcome.get("error")
        detail = str(error.localizedDescription()) if error else "refused"
        return Verdict(False, self.name, detail)


class NoBiometryStrategy(Strategy):
    """Always available, never proves anything.

    Reaching this means every real route failed. The daemon stays usable, but
    re-authorisation has to fall back to the master password, so the caller is
    expected to shorten its idle window and say so in `status`.
    """

    name = "none"

    def available(self) -> bool:
        return True

    def authenticate(self, reason: str, abandoned: threading.Event | None = None) -> Verdict:
        return Verdict(False, self.name, "no biometric route is available on this machine")


class Biometrics:
    """Picks a working strategy once, then serialises prompts through it."""

    def __init__(self, strategies: list[Strategy] | None = None) -> None:
        self._strategies = strategies or [
            LocalAuthenticationStrategy(POLICY_BIOMETRICS, "localauthentication-biometrics"),
            LocalAuthenticationStrategy(POLICY_DEVICE_OWNER, "localauthentication-device-owner"),
            NoBiometryStrategy(),
        ]
        self._chosen: Strategy | None = None
        # One prompt in flight at a time: concurrent `get`s must queue behind a
        # single dialog rather than stack three on top of each other.
        self._lock = threading.Lock()

    @property
    def strategy_name(self) -> str:
        return self._resolve().name

    @property
    def usable(self) -> bool:
        return not isinstance(self._resolve(), NoBiometryStrategy)

    def _resolve(self) -> Strategy:
        if self._chosen is None:
            self._chosen = next(
                (s for s in self._strategies if s.available()), self._strategies[-1]
            )
        return self._chosen

    def authenticate(self, reason: str, abandoned: threading.Event | None = None) -> Verdict:
        # Queued behind another client's dialog, a request whose own client leaves must
        # leave the queue too, instead of waiting out a prompt that is not its own.
        while not self._lock.acquire(timeout=ABANDON_POLL_S):
            if abandoned is not None and abandoned.is_set():
                return Verdict(False, self.strategy_name, CLIENT_LEFT)
        try:
            return self._resolve().authenticate(reason, abandoned=abandoned)
        finally:
            self._lock.release()
