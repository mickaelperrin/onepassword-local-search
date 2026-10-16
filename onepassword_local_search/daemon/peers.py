"""Which clients may talk to the daemon, and how one proves it is itself.

Socket permissions restrict access to the user, never to an application. Two
controls narrow it further, and neither is sufficient alone:

**A code signing requirement on the connecting process** says the peer is
Raycast rather than a shell script. That is verified from the peer's *audit
token*, never from its pid: a pid can be recycled between the connect and the
check, and that race is a vulnerability class several macOS applications have
shipped. It is opt-in per client -- `op-local client pin` -- and lives in
`peer_identity`, which also says what the spike measured Raycast to be.

**A bearer token, held in the extension's own preferences**, says it is *this*
extension. That distinction cannot come from code signing, because every Raycast
extension runs under Raycast's identity; what separates them is that Raycast
isolates preference storage per extension, so one extension cannot read another's.

Only the token's hash is stored. Losing the file means re-enrolling, not leaking.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from pathlib import Path

from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.lib.private_files import ensure_private_dir, write_private

TOKEN_BYTES = 32


class AlreadyEnrolled(ManagedException):
    """A name is taken, and minting it a new token would retire the one its client holds.

    Refused by default because that retirement is silent on the client's side: every
    request it makes starts failing as an untrusted peer, and a client configured to fall
    back -- as the Raycast extension is -- goes on working, only slowly, with nothing to
    say why. That is precisely how a working token died in the middle of a session.
    """

    def __init__(self, name: str, created_at: str | None) -> None:
        since = f" since {created_at}" if created_at else ""
        super().__init__(
            f"{name} is already enrolled{since}. Enrolling it again retires the token it "
            f"holds now, and it stops being served until the new one is pasted in. "
            f"Re-run with --replace if that is what you want."
        )


@dataclass
class Client:
    name: str
    token_hash: str
    requirement: str | None = None  # what the connecting process must satisfy
    created_at: str | None = None
    parent_requirement: str | None = None  # ...and the process that launched it


class PeerRegistry:
    def __init__(self, path: Path) -> None:
        self.path = path

    def _load(self) -> dict[str, Client]:
        try:
            payload = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        return {
            name: Client(name=name, **{k: v for k, v in entry.items() if k != "name"})
            for name, entry in payload.items()
        }

    def _save(self, clients: dict[str, Client]) -> None:
        ensure_private_dir(self.path.parent)
        payload = {
            name: {
                "token_hash": client.token_hash,
                "requirement": client.requirement,
                "parent_requirement": client.parent_requirement,
                "created_at": client.created_at,
            }
            for name, client in clients.items()
        }
        write_private(self.path, json.dumps(payload, indent=2, sort_keys=True))

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def enroll(self, name: str, requirement: str | None = None, replace: bool = False) -> str:
        """Mint a token for a client. Returned once and never recoverable.

        A name already enrolled is refused unless `replace` says the old token is meant
        to stop working. See `AlreadyEnrolled`.
        """
        import time

        clients = self._load()
        if name in clients and not replace:
            raise AlreadyEnrolled(name, clients[name].created_at)
        token = secrets.token_urlsafe(TOKEN_BYTES)
        clients[name] = Client(
            name=name,
            token_hash=self._hash(token),
            requirement=requirement,
            created_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        )
        self._save(clients)
        return token

    def pin(self, name: str, pin) -> None:
        """Bind an enrolled client's token to a program. The token itself is kept, so
        nothing has to be pasted again."""
        clients = self._load()
        if name not in clients:
            raise KeyError(name)
        clients[name].requirement = pin.requirement
        clients[name].parent_requirement = pin.parent_requirement
        self._save(clients)

    def unpin(self, name: str) -> None:
        clients = self._load()
        if name not in clients:
            raise KeyError(name)
        clients[name].requirement = None
        clients[name].parent_requirement = None
        self._save(clients)

    def revoke(self, name: str) -> bool:
        clients = self._load()
        if name not in clients:
            return False
        del clients[name]
        self._save(clients)
        return True

    def list_clients(self) -> list[Client]:
        return sorted(self._load().values(), key=lambda c: c.name)

    def identify(self, token: str | None) -> str | None:
        """Return the client name a token belongs to, in constant time."""
        client = self.find(token)
        return client.name if client else None

    def find(self, token: str | None) -> Client | None:
        """Return the client a token belongs to, pin included, in constant time.

        Compared against every enrolled hash without short-circuiting, so the
        time taken does not reveal how far a guess got.
        """
        if not token:
            return None
        candidate = self._hash(token)
        matched: Client | None = None
        for client in self._load().values():
            if hmac.compare_digest(candidate, client.token_hash):
                matched = client
        return matched

    def is_empty(self) -> bool:
        return not self._load()
