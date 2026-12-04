"""The three-state machine, and what bounds an authorisation.

1Password itself distinguishes two things that are easy to conflate, and this
module keeps them apart for the same reason it does: the app holding your keys,
and the CLI being allowed to ask for one. Merge them and re-authorising after ten
idle minutes would mean retyping a master password every ten minutes -- more
friction than the situation this project exists to fix, not less.

    locked        no keys at all            -> master password + biometry
    unauthorized  keys in memory, idle      -> biometry alone, about a second
    authorized    keys in memory, serving

Time alone does not bound an authorisation, which is the part worth dwelling on.
A window of any length permits an unlimited number of reads inside it, so a
client that gets in during an open window can drain 7822 items in two seconds
without a sound. Shortening the window from ten minutes to two changes nothing
about that. The quota does: one authorisation is worth a fixed number of secrets
and a fixed rate, so a drain attempt hits the ceiling in milliseconds and turns
into a prompt storm nobody could miss.

Authorisation is per client, not global. Raycast authorising itself does not
authorise a terminal, and each carries its own window, quota and audit trail.
"""

from __future__ import annotations

import os
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum

#: Aligned on 1Password's own CLI authorisation policy, deliberately.
#:
#: Both are overridable, because this is the honest lever for "I am asked too
#: often" -- the dishonest one being to store the master password. Raising the hard
#: TTL widens the window in which a live process holds the keys; it does not create
#: a secret at rest. Storing the password would, and next to the Secret Key that
#: already sits in `~/.op/config` in the clear that would turn one disk read into a
#: full account takeover rather than local decryption.
DEFAULT_IDLE_TTL_S = 10 * 60
DEFAULT_HARD_TTL_S = 12 * 60 * 60


def _seconds_from_env(name: str, default: float) -> float:
    """Read a TTL from the environment, ignoring anything that is not a number.

    A malformed value falls back to the default rather than raising: a typo in a
    launchd plist must not leave the daemon unable to start, and must certainly not
    be read as "no limit".
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default

#: Normal use is one to three secrets per window; these leave generous headroom
#: while still turning a bulk read into something loud.
DEFAULT_MAX_SECRETS_PER_AUTH = 25
DEFAULT_MAX_SECRETS_PER_MINUTE = 10

#: How far the wall clock may run ahead of the monotonic clock before we call it
#: a suspend. Below this it is ordinary scheduling jitter.
SLEEP_DETECTION_THRESHOLD_S = 5


class State(str, Enum):
    LOCKED = "locked"
    UNAUTHORIZED = "unauthorized"
    AUTHORIZED = "authorized"


@dataclass
class QuotaPolicy:
    max_secrets_per_auth: int = DEFAULT_MAX_SECRETS_PER_AUTH
    max_secrets_per_minute: int = DEFAULT_MAX_SECRETS_PER_MINUTE


@dataclass
class LockPolicy:
    idle_ttl_s: float = field(
        default_factory=lambda: _seconds_from_env("OP_LOCAL_IDLE_TTL", DEFAULT_IDLE_TTL_S)
    )
    hard_ttl_s: float = field(
        default_factory=lambda: _seconds_from_env("OP_LOCAL_HARD_TTL", DEFAULT_HARD_TTL_S)
    )
    quota: QuotaPolicy = field(default_factory=QuotaPolicy)


class QuotaExceeded(Exception):
    """The authorisation has spent its budget of secrets."""


@dataclass
class ClientSession:
    """One enrolled client's authorisation window."""

    name: str
    authorized_at: float | None = None  # monotonic
    last_activity: float = field(default_factory=time.monotonic)
    secrets_read: int = 0
    recent_reads: deque = field(default_factory=lambda: deque(maxlen=256))

    def authorize(self, now: float) -> None:
        """Start a fresh window. The quota resets with it, by design: proving
        presence again is what buys the next budget."""
        self.authorized_at = now
        self.last_activity = now
        self.secrets_read = 0
        self.recent_reads.clear()

    def deauthorize(self) -> None:
        self.authorized_at = None

    def is_authorized(self, now: float, policy: LockPolicy) -> bool:
        if self.authorized_at is None:
            return False
        return (now - self.last_activity) < policy.idle_ttl_s

    def touch(self, now: float) -> None:
        self.last_activity = now

    def spend_secret(self, now: float, policy: LockPolicy) -> None:
        """Account for one secret handed out, or refuse."""
        window_start = now - 60
        while self.recent_reads and self.recent_reads[0] < window_start:
            self.recent_reads.popleft()

        if self.secrets_read >= policy.quota.max_secrets_per_auth:
            raise QuotaExceeded(
                f"this authorisation has already returned "
                f"{policy.quota.max_secrets_per_auth} secrets; authenticate again to continue"
            )
        if len(self.recent_reads) >= policy.quota.max_secrets_per_minute:
            raise QuotaExceeded(
                f"more than {policy.quota.max_secrets_per_minute} secrets in a minute; "
                f"authenticate again to continue"
            )
        self.secrets_read += 1
        self.recent_reads.append(now)

    # The readers below run on `status`, which the daemon serves in a worker
    # thread with no lock around the session. They count over a copy and never
    # pop: purging stays the job of `spend_secret` alone. The copy itself relies
    # on CPython's GIL making `list(deque)` atomic; a free-threaded build would
    # need a lock here.

    def _window(self, now: float) -> list:
        window_start = now - 60
        return [t for t in list(self.recent_reads) if t >= window_start]

    def reads_in_window(self, now: float) -> int:
        """Secrets handed out in the sliding minute, whatever process asked."""
        return len(self._window(now))

    def window_frees_in(self, now: float) -> float:
        """Seconds until the oldest read of the minute leaves it; 0 when empty.

        Reported as soon as one read is in the window, not only when it is full:
        a caller keeping a margin needs to know how long that margin lasts.
        """
        recent = self._window(now)
        if not recent:
            return 0
        return max(0, 60 - (now - recent[0]))


class DaemonSession:
    """Key material, and who is currently allowed to use it."""

    def __init__(self, policy: LockPolicy | None = None, clock=time.monotonic, wall_clock=time.time):
        self.policy = policy or LockPolicy()
        self._clock = clock
        self._wall_clock = wall_clock
        self.account_service = None
        self.unlocked_at: float | None = None
        self.clients: dict[str, ClientSession] = {}
        self._last_tick_monotonic = clock()
        self._last_tick_wall = wall_clock()

    # -- key material --------------------------------------------------------

    @property
    def has_keys(self) -> bool:
        return self.account_service is not None and bool(self.account_service.decryptors)

    def adopt(self, account_service, age_s: float = 0.0) -> None:
        """Take the keys. `age_s` says how long ago they were first unlocked by password.

        Keys reopened from the Secure Enclave keep the anchor of the password that
        sealed them: restored on day five, they still go on day fifteen, not twenty.
        """
        self.account_service = account_service
        self.unlocked_at = self._clock() - max(0.0, age_s)

    def lock(self) -> None:
        """Forget everything. The only way back is a master password."""
        if self.account_service is not None:
            self.account_service.lock()
        self.account_service = None
        self.unlocked_at = None
        for client in self.clients.values():
            client.deauthorize()

    def deauthorize_all(self) -> None:
        """Keep the keys, require presence again. What a suspend or an idle
        timeout causes."""
        for client in self.clients.values():
            client.deauthorize()

    # -- per-client authorisation -------------------------------------------

    def client(self, name: str) -> ClientSession:
        if name not in self.clients:
            self.clients[name] = ClientSession(name=name)
        return self.clients[name]

    def state_for(self, name: str) -> State:
        if not self.has_keys:
            return State.LOCKED
        client = self.clients.get(name)
        if client is None or not client.is_authorized(self._clock(), self.policy):
            return State.UNAUTHORIZED
        return State.AUTHORIZED

    def authorize(self, name: str) -> None:
        self.client(name).authorize(self._clock())

    def touch(self, name: str) -> None:
        self.client(name).touch(self._clock())

    def spend_secret(self, name: str) -> None:
        self.client(name).spend_secret(self._clock(), self.policy)

    # -- expiry --------------------------------------------------------------

    def tick(self) -> list[str]:
        """Apply the policy. Returns the reasons anything changed.

        Sleep is detected by comparing the two clocks rather than by subscribing
        to a notification: on macOS the monotonic clock does not advance while
        suspended and the wall clock does, so the drift between them measures the
        nap exactly, with no dependency on PyObjC being installed. A notification
        observer is still worth adding on top, because it fires *before* suspend
        and so can wipe keys before they can reach a hibernation image.
        """
        events: list[str] = []
        now = self._clock()
        wall = self._wall_clock()

        drift = (wall - self._last_tick_wall) - (now - self._last_tick_monotonic)
        self._last_tick_monotonic = now
        self._last_tick_wall = wall
        if drift > SLEEP_DETECTION_THRESHOLD_S and self.has_keys:
            self.deauthorize_all()
            events.append(f"suspend detected ({drift:.0f}s); re-authentication required")

        if self.has_keys and self.unlocked_at is not None:
            if (now - self.unlocked_at) >= self.policy.hard_ttl_s:
                self.lock()
                events.append("maximum unlock duration reached; keys discarded")
                return events

        for client in self.clients.values():
            if client.authorized_at is None:
                continue
            if (now - client.last_activity) >= self.policy.idle_ttl_s:
                client.deauthorize()
                events.append(f"{client.name}: idle, re-authentication required")

        return events

    # -- reporting -----------------------------------------------------------

    def describe(self, name: str) -> dict:
        now = self._clock()
        client = self.clients.get(name)
        authorized = client is not None and client.is_authorized(now, self.policy)
        window = client._window(now) if client else []
        return {
            "state": self.state_for(name).value,
            "has_keys": self.has_keys,
            "idle_expires_in": (
                max(0, self.policy.idle_ttl_s - (now - client.last_activity))
                if authorized and client is not None
                else None
            ),
            "hard_expires_in": (
                max(0, self.policy.hard_ttl_s - (now - self.unlocked_at))
                if self.unlocked_at is not None
                else None
            ),
            "secrets_read": client.secrets_read if client else 0,
            "secrets_remaining": (
                max(0, self.policy.quota.max_secrets_per_auth - client.secrets_read)
                if client
                else self.policy.quota.max_secrets_per_auth
            ),
            # Reads in the sliding minute, counted across every process of this
            # client: a caller pacing itself on its own count alone cannot see them.
            # One snapshot for both figures, so they never disagree.
            "secrets_this_minute": len(window),
            "max_secrets_per_minute": self.policy.quota.max_secrets_per_minute,
            "minute_frees_in": max(0, 60 - (now - window[0])) if window else 0,
        }
